# クラスタ運用手順

対象: フェーズ2（ノード認証・クラスタメンバーシップ）時点の `qorynth` CLI と
Raft メンバーシップレジストリ。秘密鍵は運用者の手元からのみ扱い、パッケージ配布物に
含めない。

## 1. ブートストラップ

```sh
# オフライン Root（署名専用マシンで実行）
qorynth ca init --out-dir root
qorynth ca intermediate create --root-dir root --role node --out-dir node-ca

# 公開クラスタパッケージの作成（root/key.der から genesis と空スナップショットに署名する）
qorynth cluster init --cluster <id> \
  --root-dir root --intermediate node=node-ca \
  --out cluster.pkg
# または創設者の登録まで一括で行う
qorynth cluster bootstrap --cluster <id> \
  --root-dir root --intermediate node=node-ca \
  --spki founder.spki --leaf-out founder-leaf.pem \
  --out cluster.pkg
qorynth cluster inspect --package cluster.pkg   # genesis: valid を確認
```

- `cluster.pkg` は公開データ（Root・中間 CA・認可スナップショット・genesis 署名）。
  管理者が帯域外で配布する。秘密鍵は含まない。
- `genesis: valid (root ...)` が出ること。不正・改ざんは `invalid genesis` で失敗する。
- 創設メンバーは Raft の `initialize_single` で 1 台を voter にし、
  `ensure_voter(id, timeout)` で 3 voter に拡大する。
  `ensure_voter` はリーダー上で呼ぶ。learner 追加 → リーダー最終ログへの
  追従待ち → voter 昇格を一括で行い、遷移中の `InProgress` は自動リトライする。
  リーダーを失うと `NotLeader` で即失敗する。

## 2. メンバー追加（参加承認）

```sh
# 候補: 鍵を生成し SPKI を提出（TPM の場合は TpmIdentity::provision の SPKI）
qorynth ca issue --intermediate-dir node-ca --role node --cluster <id> \
  --spki candidate.spki --out-dir candidate-leaf

# 承認者: 葉をパッケージに登録（fingerprint・期限・NodeId を記録）
qorynth member add --package cluster.pkg --leaf candidate-leaf/cert.pem
qorynth member list --package cluster.pkg
```

- Raft 運用では承認を `MembershipNode::add_member` でコミットし、
  全 voter が `wait_applied` で適用する。Raft 参加自体は `ensure_voter` で行う
  （先に voter 化してから認可エントリをコミットすると、候補が確実に追従する）。
- ノード側は `AuthorizationSync` がコミット済みスナップショットを自動で
  `SnapshotAuthorizer` に反映する。手動 publish は不要。

## 3. 失効

```sh
qorynth member revoke --package cluster.pkg --node-id <hex>
# または --fingerprint <hex> で葉単位
```

- Raft 運用では `MembershipNode::revoke` をコミットする。
  `publish_snapshot` / `AuthorizationSync` がそのピアの既存接続を
  アプリケーションコード `0x300` で閉じ、以後のハンドシェイクを拒否する。
- Signaling も `SignalServer::apply_snapshot` で Active 集合の更新と
  Revoked 接続の切断（同じく `0x300`）を行う。

## 4. 再起動と復旧

- Raft ログ・状態機械は redb ファイル（`RedbStore`）に永続化する。
  同じファイルで `start_persistent` すれば適用済み状態と `log_id` が復元され、
  そのまま書き込みを継続できる。
- 停止していたフォロワーは再起動後にリーダーから追いつく。
  purge 済みログ欠落時は InstallSnapshot で状態転送される（`qorynth-raft/1`）。
- フォロワー 1 台停止中も残り 2 台（3 voter の過半数）でコミットできる。

## 5. 通信面の固定値

- ALPN: `qorynth-p2p/1`（データ）、`qorynth-signal/1`、`qorynth-signal-sync/1`、
  `qorynth-raft/1`（Raft RPC）。
- Raft RPC は 1 本の双方向ストリームに postcard 1 メッセージ（上限 32 MiB）。
  ピアの合意用アドレスは `QuicNetwork` の `NodeId → SocketAddr` 表に事前登録する
  （追加予定の learner を含める）。
- 両端が同時にダイヤルすると重複選択で片方が `DuplicatePeer` になる。
  受理側が受け入れた接続を共有するため、敗者側は受理済み接続で再利用する。
- Raft 設定の既定: heartbeat 200ms、election timeout 1〜2s。
  スナップショット閾値は `start_quic_with_config` で調整する。

## 6. 常駐ノード

```sh
# 1 台目（創設者）: peers ファイルに全合意アドレスを列挙して起動
printf '%s=%s\n' "<node-id>" "127.0.0.1:17172" > peers
qorynth-node run --cluster-file cluster.pkg \
  --leaf founder-leaf.pem --key founder-key.der \
  --data-addr 127.0.0.1:17171 --raft-addr 127.0.0.1:17172 \
  --db node.redb --peer-file peers --bootstrap
```

- `run` はデータ面（`qorynth-p2p/1`）と Raft 面（`qorynth-raft/1`）の両方を開き、
  redb 永続化と認可同期（Raft→データ面）を開始する。`--bootstrap` は初回のみ。
- 2 台目以降は同じ `cluster.pkg` と `peers` ファイルで `--bootstrap` なしに起動する。
  候補の承認は `member approve` でパッケージを更新し、各ノードに配布するだけ:
  リーダーの PackageSync が差分を検知して learner 追加→追従待ち→voter 昇格と
  認可エントリのコミットを自動で行う。失効も同様に Raft へコミットされ、
  既存接続の切断と再接続拒否が自動で反映される。
- peers ファイル形式: 1 行 `hex-node-id=raft-addr`。空行と `#` コメント可。
- 完全に失効したメンバー（Active エントリが残っていない）は voter 集合からも
  自動で外れる。ローカルノード自身の離脱だけは手動で行う:
  デーモンを止め、パッケージ配布対象から外す。

## 7. 検証の対応表

| 手順 | テスト |
| --- | --- |
| 3 voter の合意・1 台停止耐性 | `qorynth-consensus/tests/cluster.rs` |
| 再起動復旧・フォロワー追従 | `qorynth-consensus/tests/persistence.rs` |
| QUIC RPC での合意 | `qorynth-consensus/tests/quic_rpc.rs` |
| スナップショット転送 | `qorynth-consensus/tests/quic_snapshot.rs` |
| Raft コミット→mTLS 認可 | `qorynth-node/tests/raft_authorization.rs` |
| 失効の既存接続切断 | `qorynth-node/tests/revocation.rs` |
| 自動反映ループ | `qorynth-node/tests/authorization_sync.rs` |
| Signal の失効反映 | `qorynth-signal/tests/revocation.rs` |
| 3 voter + 候補の全行程 E2E | `qorynth-node/tests/cluster_e2e.rs` |
| 常駐 2 ノードのファイル駆動 E2E | `qorynth-node/tests/daemon.rs` |
| PackageSync の昇格・失効・離脱 | `qorynth-node/tests/package_sync.rs` |
| learner→voter / voter 離脱 | `qorynth-consensus/tests/cluster.rs` |
| learner→voter 自動昇格 | `qorynth-consensus/tests/cluster.rs` |
| package 変更時の genesis 強制 | `qorynth-cli/tests/cluster.rs` |
| TPM 鍵の発行→認可（要 swtpm） | `qorynth-tpm/tests/tpm_issuance.rs`（`#[ignore]`、`TCTI` が必要。2026-12-09 に disposable swtpm で 2 件とも成功を確認。EK なし製造＋実行ごとに fresh な state が必要。下記参照） |
