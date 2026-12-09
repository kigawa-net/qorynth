# 開発計画 — Qorynth

## 実装順序

### フェーズ1: P2P通信と冗長Signaling

**目標:** 3ノード間のP2P接続確立とSignalingサービスの冗長化

**タスク:**
- [x] プロトタイピング: QUICベースのP2P接続（T1）— `qorynth-transport`（`PeerEndpoint`、mTLS verifier）、`qorynth-proto`（ID・署名・フレーミング）、`qorynth-tpm`（TPM 署名）
- [x] Peer Discovery メカニズム（Signaling 経由。mDNS / DNS-SD は実装せず。T2）— `qorynth-node`（`discovery.rs`、`connector.rs`、`candidates.rs`、`state_store.rs`）
- [x] NAT Traversal（hole punching。外部 STUN 不使用・ICE 非採用・relay/TURN 既定オフ。詳細は [nat-traversal.md](nat-traversal.md)。T3）— `qorynth-transport`（`mux.rs`）、`qorynth-node`（`puncher.rs`）、`qorynth-testkit`（`SimNat`）
- [x] Signalingサーバーの実装（3ノード冗長化。T4）— `qorynth-signal`（`server.rs`、`registry.rs`、`rate_limit.rs`、`subscribers.rs`）、`qorynth-node`（`signal_client.rs`）。プロトコルは [signaling-protocol.md](signaling-protocol.md)
- [x] Signaling間の状態同期（T5）— `qorynth-signal`（`sync.rs`）

**検証:** SimNat 上で 3 ノード × 3 Signal の全 3 ペア相互接続を確認済み（`node/tests/punch.rs`）。実環境の NAT 種別調査と relay 要否判断は未了

### フェーズ2: ノード認証・メンバーシップ管理

**目標:** 信頼できるノードのみがクラスタに参加できる仕組み

**タスク:**
- [x] mTLS証明書管理（自己署名CAの構築）— `qorynth-pki`（`RootCa`/`IntermediateCa`/`LeafProfile`/`verify_leaf_chain`、オフラインRoot＋ロール別中間CA、P-256のみ、SAN URI `qorynth://<cluster>/<role>/<node_id>`）、`qorynth-proto::auth`、`qorynth-cli`（`ca` コマンド）
- [x] TPM 2.0によるノードIDの生成・保持 — `qorynth-tpm`（永続ハンドルへの provision/restore、ring 署名）。disposable swtpm で `#[ignore]` 2件の実実行を確認済み（2026-12-09）
- [x] クラスタメンバーシップの追加/削除プロトコル — `ClusterPackage`（version 3、genesis＋スナップショットの root 署名）、CLI（`cluster init/inspect/bootstrap`、`member add/revoke/list/request/approve`）、`ensure_voter`/`ensure_removed`（InProgress リトライ、最終 voter 拒否）、`PackageSync`（ファイル駆動の昇格・失効・離脱）、常駐ノード `qorynth-node run`
- [x] メンバーシップ情報のRaftによる同期 — `qorynth-consensus`（openraft 0.9＋redb 永続化、QUIC RPC `qorynth-raft/1`、スナップショット転送）、`AuthorizationSync`（Raft→データ面の自動反映）、`SignalServer::apply_snapshot`（失効時の既存接続切断 `0x300`）

**検証:** 不正なノードがクラスタ参加できないことを確認済み（`node/tests/pki_authorization.rs`: 未登録証明書・失効メンバー・他クラスタ葉の拒否、`node/tests/cluster_e2e.rs`: 3 voter＋候補の全行程、`node/tests/daemon.rs`: 常駐2ノードのファイル駆動E2E）

### フェーズ3: 3-of-5端末承認

**目標:** HSM有効化に必要な複数端末承認の仕組み

**タスク:**
- [ ] 端末登録（WebAuthn/Passkey）
- [ ] 承認投票のプロトコル設計
- [ ] クォーラム判定ロジック
- [ ] 承認状態の永続化

**検証:** 3台未満では承認成立しない、4台以上で成立することを確認

### フェーズ4: HSM有効化状態管理

**目標:** クラスタ全体の有効化状態を管理

**タスク:**
- [ ] 状態遷移マシン（LOCKED / ACTIVE / INVALIDATED）
- [ ] ノード再起動時の状態復旧
- [ ] クォーラムに基づく状態決定
- [ ] フェイルオーバー時の状態一貫性

**検証:** ノード停止・再起動時の状態遷移が正しく動作することを確認

### フェーズ5: 閾値暗号による分散鍵処理

**目標:** 秘密鍵を分散保持し、2-of-3クォーラムで鍵処理

**タスク:**
- [ ] 閾値暗号プロトコルの選定と実装
- [ ] DKG（Distributed Key Generation）の実装
- [ ] 分散復号プロトコル
- [ ] 鍵Shareのローテーション

**検証:** 1台だけのノードでは復号できない、2台以上で復号できることを確認

**設計判断:** 閾値暗号方式の選定がこのフェーズのキーマイルストーン

### フェーズ6: OpenBao Auto-Unseal連携

**目標:** OpenBaoのAuto-UnsealをQorynth経由で実行

**タスク:**
- [ ] OpenBao Auto-Unsealプロトコルの調査
- [ ] Seal Gatewayの実装
- [ ] Unseal Key Partの取得・返却フロー
- [ ] OpenBaoとのエンドツーエンド統合テスト

**設計判断:** PKCS#11互換レイヤー vs 専用KMSプラグイン

### フェーズ7: 鍵バックアップ・復旧・盗難時失効

**目標:** 障害復旧とセキュリティインシデント対応

**タスク:**
- [ ] 鍵Shareの分散バックアップ
- [ ] バックアップからの復旧手順
- [ ] 盗難ノードの検知と失効
- [ ] 鍵Shareの更新（再シェアリング）

## 未決定事項のスケジュール

| 項目 | 決定時期 | 依存 |
|---|---|---|
| 言語・技術スタック | フェーズ1前（決定済み: Rust、2026-11-22。tech-stack.md） | 全体 |
| 閾値暗号プロトコル | フェーズ5前 | フェーズ4以降の設計に先行 |
| OpenBao連携方式 | フェーズ6前 | フェーズ5と並行して決定 |
| HSM実装（既製/TPM） | フェーズ5前 | 閾値暗号と連動 |
| NAT Traversal戦略 | フェーズ1内（方針と実装は完了。relay の要否は実環境調査後） | P2P実装と並行 |

## 初回リリースの範囲（MVP）

MVPでは以下を達成することを目指す:

1. 3ノード間のP2P接続
2. 2-of-3分散鍵保持（プロトタイプレベルの暗号）
3. OpenBao Auto-Unsealとの連携（単一Signaling）
4. 基本状態管理（LOCKED / ACTIVE）
