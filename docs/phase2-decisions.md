# フェーズ2の確定事項

## P2-1 認証契約

- `qorynth_proto::auth::CertRole` は `node`、`seal`、`signal`、`bao`、`admin` の5種。Signaling の wire `Role` は従来どおり Node、Seal、Signal の3種。共通ロールを相互変換できる。
- `ClusterId` は ASCII 1〜63 バイト。小文字英字、数字、内部のハイフンを許可し、先頭・末尾は英数字に限定する。デシリアライズ時も同じ規則を適用する。
- 葉の URI SAN は `qorynth://<cluster>/<role>/<node_id>`。NodeId は DER SPKI の SHA-256 を小文字 hex 64桁で表す。大文字、別スキーム、ポート、パーセントエンコード、余分なパス、クエリ、フラグメントを拒否する。
- 葉指紋は証明書全体の DER の SHA-256。認可スナップショットの各エントリは NodeId、ロール、状態（Active/Revoked）、葉指紋、葉の期限、追加時刻、追加 LogId を保持する。時刻は UTC Unix 秒。LogId はこの契約では `u64`。
- スナップショットでは現行状態を葉指紋ごとに1件保持し、更新中は同じ NodeId の旧葉・新葉を併記できる。NodeId 検索は最大の追加 LogId を返す。特定の葉の照合には指紋検索を使う。Active 抽出は状態で絞り、期限は利用側で確認する。
- 参加要求、発行承認、登録承認に個別の版付き署名ドメインを予約する。各用途の署名対象と参加・承認処理は後続の実装で定義する。

## P2-2 証明書発行・検証

| 証明書 | Basic Constraints | KU | EKU | 既定期間 |
| --- | --- | --- | --- | --- |
| オフライン Root | CA=true、pathLen=1 | keyCertSign | なし | 3650日 |
| ロール別中間 CA | CA=true、pathLen=0 | keyCertSign | なし | 1095日 |
| Node / Signal | CA=false | digitalSignature | clientAuth + serverAuth | ソフトウェア鍵90日、TPM 鍵365日 |
| Seal クライアント / Bao / Admin | CA=false | digitalSignature | clientAuth | 同上 |
| Seal サーバー | CA=false | digitalSignature | serverAuth | 同上 |

- Root、各中間、葉に P-256 の非圧縮公開鍵と ECDSA/SHA-256 署名を使う。CA と葉は別鍵を使う。Seal のクライアントとサーバーは別鍵・別証明書で運用する。葉の CN はロール名と NodeId の先頭16桁をハイフンで連結する。葉には正規 URI SAN を1個付け、Seal サーバーには追加で DNS SAN を1個付ける。
- CA の許可ロールは `urn:qorynth:ca-role:<role>` の SAN URI に記録する。Root は1種以上、中間は1種を持つ。ロールの照合には、実際に経路に使われた中間の DER と署名済み SAN を使う。
- 発行時刻を `notBefore` とし、`notAfter` は指定期間と発行元期限の早い方に設定する。検証は両端を含む UTC Unix 秒で行い、猶予を加えない。子証明書の全有効区間が発行元の区間に収まることも確認する。
- 検証の信頼入力は帯域外で取得した Root とロール別中間の DER。提示側のチェーンは葉と中間1枚で構成する。Root の自己署名、中間の署名とピン、WebPKI が検証した実経路、KU/EKU、SAN、SPKI 由来の NodeId を確認する。期待値を渡した場合は NodeId、ロール、クラスタすべてを照合する。未知 CA、誤ピン、Root 直署名の葉、誤ロール、別クラスタ、時刻範囲外、誤った用途、不正な SAN、SPKI と NodeId の不一致を拒否する。
- PKCS#10 を使うときは P-256/SHA-256 署名による鍵保有を確認し、証明書の属性は発行側のプロファイルから設定する。SPKI を直接渡す経路では、鍵の由来を呼び出し側で確認する。TPM 鍵の証拠検証、登録済み葉指紋の照合、方向別・ALPN 別の接続認可は後続の統合で扱う。
- 発行 API はローカル鍵または `rcgen::RemoteKeyPair` から構成した署名器を受け付ける。CLI はファイル鍵を使う。

## CLI

`qorynth ca` から操作する。以下は Node ロールの例。

```sh
qorynth ca init --out-dir root
qorynth ca intermediate create --root-dir root --role node --out-dir node-ca
qorynth ca issue --intermediate-dir node-ca --role node --cluster cluster-01 --spki node-spki.pem --out-dir node-leaf
qorynth ca inspect node-leaf/cert.pem
qorynth ca verify --chain node-leaf/cert.pem node-ca/cert.pem --root root/cert.pem --pinned-intermediate trusted-node-ca.pem
```

- 出力先は新規ディレクトリで、権限を `0700` とする。CA の PKCS#8 鍵ファイルは `0600`。出力形式は `--format pem|der|both`（既定は `both`）。読み込みは PEM と DER に対応し、既定出力の CA ディレクトリでは DER ファイルを優先する。
- `issue` は `--spki` または `--csr` を指定する。`--tpm` で365日のプロファイル、`--seal-server-dns` で Seal サーバープロファイルを選ぶ。
- `verify` の `--chain` は葉を先頭にした PEM バンドルまたは証明書ファイルの列を受け付ける。検証対象の期待値を渡すには `--node-id`、`--role`、`--cluster` を併用する。`inspect` は公開メタデータを表示する。

## P2-5（第一段階）: 接続認可への統合

- `qorynth-transport` に `PeerAuthorizer` トレイトを追加した。TLS チェーン検証の後に呼ばれ、`AuthorizedPeer { node_id, role }` を返す。authorizer を設定したエンドポイントでは、静的な `members` 集合の代わりにこれが認可の判断を行う（ハンドシェイク時・接続登録時の両方）。
- `qorynth-node::authorizer::SnapshotAuthorizer` は、ピン留めした Root と中間 CA で `qorynth_pki::verify_leaf_chain` を実行し、`AuthorizationSnapshot` のうち**葉の DER 指紋**が Active で、NodeId・ロール・期限が一致する接続だけを許可する。失効（Revoked）や未登録の指紋は拒否する。
- authorizer はスナップショットを `RwLock` 経由で共有するため、Raft 適用後に `set_snapshot` で差し替えれば、次のハンドシェイクから新しい認可が効く。既存接続の切断は `PeerEndpoint::revoke` で行う（P2-7）。
- 統合テスト `crates/qorynth-node/tests/pki_authorization.rs`: 同一 CA が発行した未登録の葉（正規の証明書）が拒否されること、登録済みメンバー同士は接続できること、スナップショットで Revoked にしたメンバーが拒否されることを確認。

## P2-6（第一段階）: クラスタパッケージと参加承認（静的スナップショット運用）

- `qorynth_proto::auth::ClusterPackage`（version 1）を追加した。内容は ClusterId、Root DER、ロール別中間 DER、`AuthorizationSnapshot`。postcard で直列化し、秘密鍵は含めない。デコード時に版と ClusterId の一致を検査する。
- CLI:
  - `qorynth cluster init --cluster <id> --root-dir <dir> --intermediate node=<dir> --out <file>`
  - `qorynth cluster inspect --package <file>`
  - `qorynth member add --package <file> --leaf <cert> [--role <role>]`（SAN URI から NodeId・ロール・クラスタを取得し、葉指紋・期限を登録）
  - `qorynth member revoke --package <file> --node-id <hex> | --fingerprint <hex>`
  - `qorynth member list --package <file>`
- `qorynth_node::cluster::ClusterFile` は package を読み込み、`endpoint_config` で「自身の葉 + パッケージ内の node 中間」のチェーンと `SnapshotAuthorizer` を組み合わせた `PeerEndpointConfig` を作る。静的 members 集合は使わない。
- 検証（`crates/qorynth-node/tests/cluster_file.rs`, `crates/qorynth-cli/tests/cluster.rs`）:
  - 同一 CA が発行した未登録の葉は拒否され、パッケージに追加して再読み込みすると接続できる（参加承認の E2E）。
  - Revoked にしたメンバーは次のハンドシェイクで拒否される。
  - CLI で init → member add → list → revoke が通り、log_id が単調増加する。
- 制限: この段階のメンバーシップは**静的スナップショット**であり、Raft 同期（P2-4）と失効の自動伝播（P2-7）は未実装。パッケージの配布は帯域外（管理者がファイルを渡す）を前提とする。

## P2-4（第一段階）: openraft によるメンバーシップ合意

- 新規クレート `qorynth-consensus`。openraft 0.9（`storage-v2` 無効、`RaftStorage` 実装）を使う。
- `AuthRegistry` は決定的な状態機械。`MembershipCommand { Add(AuthorizationEntry), Revoke{node_id}, RevokeFingerprint{fingerprint} }` をコミット log index とともに適用し、`AuthorizationSnapshot` の `log_id` を単調に更新する。同一コマンド列・同一順序なら全レプリカが同一状態になる（単体テストで確認）。
- `MemoryStore` はインメモリの `RaftStorage` + `RaftLogReader` + `RaftSnapshotBuilder`（スナップショットは postcard 化した snapshot）。耐久性は無く、再起動で失われる（redb 実装は次段階）。
- `RegistryNetwork` は同一プロセス内の `Raft` ハンドルへ直接 RPC を届ける（テスト・単一プロセス評価用）。QUIC RPC アダプタは未実装。
- `MembershipNode`: `start` / `initialize_single` / `add_learner` / `change_membership` / `add_member` / `revoke` / `snapshot` / `wait_applied` / `shutdown`。
- 検証:
  - 3 voter を起動し、リーダー選出 → `Add` コミット → 全ノードが同一 `log_id`・同一状態に適用（`crates/qorynth-consensus/tests/cluster.rs`）。
  - フォロワー 1 台を停止しても残り 2 台で `Revoke` をコミットできる（過半数維持）。
  - **E2E**: Raft でコミットしたスナップショットを `SnapshotAuthorizer` に渡し、正規メンバー同士の mTLS 接続が成立、未コミットの正規証明書は拒否、コミット後にライブで認可される（`crates/qorynth-node/tests/raft_authorization.rs`）。
- 制限:
  - ストレージとネットワークはインメモリ／同一プロセス。耐久性・再起動復旧・ノード間 RPC（QUIC `qorynth-raft/1`）は未実装。
  - スナップショット転送（InstallSnapshot）は未実装（ログ purge を行わないためテストでは未使用）。
  - genesis の署名付き固定、learner→voter の運用フロー、失効の自動伝播（P2-7）は未着手。

## P2-4（第二段階）: redb 永続化と再起動復旧

- `RedbStore`（`crates/qorynth-consensus/src/store_redb.rs`）を追加。1 ファイル 2 テーブル:
  - `meta`: vote / last_purged / last_applied / membership / registry（postcard 化した `AuthorizationSnapshot`）/ snapshot_meta / snapshot_data
  - `logs`: log index → postcard 化した `Entry`
- `RaftStorage` / `RaftLogReader` / `RaftSnapshotBuilder` を実装。書き込みは redb の write transaction 単位でコミットし、`apply_to_state_machine` は状態（registry・last_applied・membership）を 1 トランザクションで永続化してから返す。
- `MembershipNode` をストレージ非依存に変更:
  - `SnapshotSource` トレイト（`snapshot()`）を導入し、`MemoryStore` / `RedbStore` が実装。
  - `MembershipNode::start(id, store, network)` / `start_memory` / `start_persistent(id, path, initial, network)`。
- 検証（`crates/qorynth-consensus/tests/persistence.rs`）:
  - 単一ノード: `Add` コミット → shutdown → 同じ redb から再起動すると、**適用済みスナップショットと log_id が復元**され、そのまま次の書き込みができる。
  - 3 ノード: 各ノードが別々の redb を持ち、**フォロワー 1 台を停止 → 残り 2 台で追加コミット → 停止ノードを同じ redb から再起動すると追いつく**（ログと状態機械の復旧）。
- 残: QUIC RPC（`qorynth-raft/1`）、スナップショット転送、genesis の署名固定、learner→voter の運用自動化。

## P2-7（第一段階）: 失効の反映と既存接続の切断

- `qorynth_node::authorizer::publish_snapshot(endpoint, authorizer, snapshot)` を追加。
  - コミット済み `AuthorizationSnapshot` を `SnapshotAuthorizer` に反映（以後のハンドシェイクは新しい認可を使う）。
  - `Revoked` の NodeId ごとに `PeerEndpoint::revoke` を呼び、当該ピアの全 ALPN の既存接続をアプリケーションコード `0x300`（`REVOCATION_CLOSE_CODE`）で閉じる。
  - 戻り値は失効として処理したエントリ数。
- 使い方: Raft がメンバーシップ変更をコミットしたら、そのスナップショットを `publish_snapshot` に渡す（`MembershipNode::snapshot()`）。ポーリングまたは変更通知で反映する。
- 検証（`crates/qorynth-node/tests/revocation.rs`）: A↔B 接続中に B を Revoked にしたスナップショットを publish すると、既存接続が閉じ、以後の B→A の新規ハンドシェイクも拒否される。
- 残: Signaling への失効反映（Signal は Raft に参加しないため、認可スナップショットの購読経路が未実装）。ノード側の自動反映ループ（watch/mpsc）も未実装で、現状は呼び出し側が publish する。

## P2-4（第三段階）: QUIC RPC とスナップショット転送

- ALPN `qorynth-raft/1`（`qorynth_proto::ALPN_RAFT`、`qorynth_transport::Alpn::Raft`）を追加した。
- `crates/qorynth-consensus/src/rpc.rs`:
  - `RaftRpc` / `RaftRpcResponse`（postcard）。AppendEntries・Vote・InstallSnapshot の 3 種を 1 本の双方向ストリームで運ぶ（1 RPC = 1 ストリーム、上限 32 MiB）。
  - `QuicNetwork`: `RaftNetworkFactory` 実装。`NodeId → SocketAddr` の表を持ち、ピアへ `Alpn::Raft` で接続する。接続はキャッシュし、失敗時は 1 回だけ再接続する。
  - `RaftRpcServer`: `PeerEndpoint::accept` で受け、`Raft::append_entries` / `vote` / `install_snapshot` へ振り分ける。
- 双方向ダイヤル対策: 両端が同時に接続すると transport の重複選択で片方が `DuplicatePeer` になる。受理側は受け入れた接続を `QuicNetwork` と共有するため、敗者側は受理済み接続を再利用して RPC を送れる（`SharedConnections`）。
- `MembershipNode::start_quic` / `start_quic_with_config`: 専用の `PeerEndpoint`（`Alpn::Raft` のみ）で Raft を開始し、RPC サーバも同時に起動する。`default_config()` と `Config` 注入でスナップショット閾値を調整できる。
- 検証:
  - `tests/quic_rpc.rs`: 3 ノードが実際の UDP/QUIC でリーダー選出 → learner 追加 → voter 昇格 → `Add` コミット → 全ノードが同一状態に適用。
  - `tests/quic_snapshot.rs`: スナップショット閾値を下げてログを purge した後、空の learner を追加すると **InstallSnapshot で追いつく**（状態機械が復元される）。
- 残: Signaling（Raft 非参加）への認可スナップショット配布、ノードの自動反映ループ、genesis の署名固定、learner→voter の運用自動化。

## P2-7（第二段階）: 自動反映ループと Signaling への反映

- `qorynth_node::membership::AuthorizationSync` を追加した。
  - `MembershipNode` の Raft メトリクス（`watch`）を購読し、コミット済み `log_id` が進むたびに `publish_snapshot` を呼ぶ。初期スナップショットも起動直後に 1 回反映する。
  - 呼び出し側が明示的に publish する必要がなくなった。`Drop`/`abort` で停止する。
- `qorynth-node` は `qorynth-consensus` を通常依存に変更した（従来はテストのみ）。
- Signaling への反映:
  - `SignalServer` を `Clone` にし、`serve` を `&self` に変更した（制御ハンドルを残したまま配信できる）。
  - `SignalServer::endpoint()` と `SignalServer::apply_snapshot(&AuthorizationSnapshot)` を追加。Active の集合を転送先メンバーシップへ反映し、Revoked の既存接続を `0x300`（`REVOCATION_CLOSE_CODE`）で閉じる。
  - エンドポイントが `PeerAuthorizer` を使う場合、authorizer 側は呼び出し側が `publish_snapshot` などで更新する（Signal クレートは node に依存しないため）。
- 検証:
  - `crates/qorynth-node/tests/authorization_sync.rs`: 単一ノード Raft で B を Revoke すると、**手動 publish なしで** B の既存接続が閉じ、以後のハンドシェイクも拒否される。
  - `crates/qorynth-signal/tests/revocation.rs`: `apply_snapshot` で A を Revoke すると A の Signal 接続が閉じ、再接続が拒否され、B は接続できる。
- 残: Signal の authorizer とノードの認可スナップショットを 1 つの配布経路で同期する運用（現状は制御側が両方を更新する）、genesis の署名固定、learner→voter の自動化、3 ノード + 候補 1 台の swtpm E2E。

## P2-6（第二段階）: genesis の署名固定

- `ClusterPackage` の形式を version 2 に上げ、`genesis: Option<SignedGenesis>` を追加した。
  - `ClusterGenesis` は不変部分（ClusterId・Root の NodeId・Root DER・ロール別中間 DER）を持つ。
  - `sign_genesis(&RecordSigner)` は Root 鍵（P-256）で `qorynth/cluster-genesis/v1 || postcard(genesis)` に署名する。署名鍵の SPKI が Root と一致しなければ拒否する。
  - `verify_genesis()` は署名を検証し、body がパッケージの不変部分と一致すること、SPKI が Root のものと一致することを確認する。改ざん（cluster/root_der/署名）は `InvalidGenesis` になる。
- CLI:
  - `cluster init` は `root/key.der`（PEM 可）から Root 鍵を読み、genesis に署名して書き出す。
  - `cluster inspect` は `genesis: valid (root ...)` / `genesis: unsigned` / 不正ならエラーを表示する。
  - `member add` / `revoke` はパッケージの genesis を保持したままスナップショットだけを更新する（genesis は不変なので再署名不要）。
- ノード側: `ClusterFile::load_verified` / `from_bytes_verified` / `verify_genesis()` を追加。通常の `load` は後方互換のため署名なしも読める。本番では verified を使う。
- 検証:
  - `qorynth-proto` の単体テストで、署名 → 検証、cluster/root_der/署名の改ざん検出、未署名の `MissingGenesis` を確認。
  - CLI テストで `cluster init` 後に `cluster inspect` が `genesis: valid` を出すことを確認。
- 残: スナップショット自身の管理者署名（現状は genesis のみ。メンバー変更は Raft の合意で保護する）、`cluster bootstrap`（常駐ノードが無いため未実装）、learner→voter の自動化、3 ノード + 候補 1 台の swtpm E2E。

## P2-8: 3 ノード + 候補 1 台の E2E と運用手順

- `crates/qorynth-node/tests/cluster_e2e.rs`:
  - 実 PKI（Root + node 中間 + 4 枚の葉）で 3 voter + 候補 1 台を起動。
  - Raft 面は `Alpn::Raft` の QUIC（`start_quic`、ピア表に 4 台を事前登録）、
    データ面は `Alpn::P2p` + `SnapshotAuthorizer` + `AuthorizationSync`。
  - 全行程: `initialize_single` → learner 追加 → 3 voter 昇格 → 創設 3 件のコミット →
    候補のデータ接続拒否 → 候補を learner 追加 → 承認コミット → 4 voter 昇格 →
    候補のデータ接続成功 → 候補を revoke → 既存接続の切断と再接続拒否 →
    残り voter 間の接続継続。
- 注意点（はまりどころ）:
  - Raft voter であっても認可スナップショット未登録のノードはデータ接続できない。
    E2E では創設 3 台全員をコミットする必要がある（2 台だけでは 3 台目が拒否される）。
  - `PeerEndpoint::accept` は最初に到着したハンドシェイクを返すため、
    テストの接続ヘルパはリトライで相手を特定せず待つ構成にしている。
- `crates/qorynth-tpm/tests/tpm_issuance.rs`（`#[ignore]`、 disposable swtpm + `TCTI` が必要）:
  - TPM 鍵を provision → SPKI に葉を発行（TPM 用 365 日プロファイル）→
    チェーン検証 → `AuthorizationEntry` を組んでスナップショットに載せるまでを確認。
  - swtpm を起動できる環境で `TCTI=... cargo test -p qorynth-tpm -- --ignored` で実行する。
- 運用手順を `docs/cluster-operations.md` に文書化（ブートストラップ・参加承認・失効・
  再起動・固定値・検証の対応表）。

## P2-6（第三段階）: 参加承認フロー（request/approve）

- `qorynth_proto::auth` に `JoinRequestBody`（cluster・role・SPKI・nonce・要求時刻）と
  `SignedJoinRequest` を追加。`qorynth/join-request/v1` ドメインで候補鍵自身が署名し、
  `sign_join_request` / `verify_join_request` で作成・検証する（署名は登録鍵の保有証明を兼ねる）。
- CLI:
  - `member request --cluster <id> --role <role> (--key-out <key> | --key <key>) --out <req>`:
    鍵の生成または読み込み、要求の署名と PEM（`JOIN REQUEST`）出力。秘密鍵は 0600。
  - `member approve --package <pkg> --request <req> --intermediate-dir <dir> --out <leaf> [--tpm] [--role <role>]`:
    署名検証、パッケージの cluster との一致確認、葉の発行（PEM 出力）、
    スナップショットへの登録を一括で行う。`--tpm` で 365 日プロファイル。
- `member add` は残し、従来手順（`ca issue` で発行済みの葉）の直接登録に使う。
  登録処理は `register_leaf` に共通化し、葉の cluster とパッケージの一致も検査する。
- 検証: `qorynth-cli/tests/cluster.rs` に request→approve→list の正常系、
  別クラスタ要求と改ざん要求の拒否、既存鍵の再利用を追加。

## P2-4（第四段階）/ P2-6（第四段階）: learner 自動昇格と genesis 強制

- `MembershipNode::ensure_voter(id, timeout)` を追加（`ConsensusError::Timeout` /
  `NotLeader` も追加）。リーダー上で呼ぶ前提で、未参加なら learner 追加、
  `metrics.replication` でリーダー最終ログへの追従を待ってから voter 昇格する。
  遷移中の `InProgress` は型で判別して期限までリトライし、リーダー喪失は即失敗する。
  `voter_ids()` / `is_member()` も公開した。
- CLI の `member add` / `approve` / `revoke` は署名済み genesis を必須化
  （`read_package_verified`）。未署名・改ざんパッケージへの変更は拒否し、
  `list` / `inspect` の参照系は従来どおり読める。
- `cluster_e2e` の手動 learner/promote ヘルパを `ensure_voter` に置換して
  ドッグフーディング（候補は先に voter 化してから認可エントリをコミットする順序に整理）。
- 検証: consensus `cluster.rs` に昇格・冪等・非リーダー即失敗のテスト、
  CLI に genesis なし変更の拒否テストを追加。

## P2-6（第五段階）: スナップショット自体の管理者署名

- `SignedSnapshot`（`qorynth/snapshot/v1` ドメイン）を追加。genesis と同じく root 鍵で
  署名するが、スナップショットは変更のたびに再発行する。配布ファイルの認証用であり、
  実行時の合意は Raft が保護する。
- `ClusterPackage` は version 3 に上げ、`snapshot_signature: Option<SignedSnapshot>` を追加。
  `sign_snapshot`（root 鍵チェック付き）と `verify_snapshot_signature`（spki==root、
  署名検証、body==現スナップショットの一致確認）を実装。
- CLI: `cluster init` は空スナップショットにも署名する。`member add` / `approve` /
  `revoke` は `--root-dir` を必須化し、変更後に root 鍵で再署名する。
  `read_package_verified` は genesis とスナップショット署名の両方を要求する。
- 検証: proto 単体テスト（往復・未署名検出・スナップショット改ざん検出・非 root 鍵の拒否）、
  CLI テスト（genesis 剥離パッケージの変更拒否、無署名編集の変更拒否）。

## 常駐ノードとファイル駆動運用（P2-8 残件の解消）

- `qorynth-node run` 常駐バイナリを追加。`ClusterFile::load_verified` でパッケージを
  検証し、データ面（P2p + SnapshotAuthorizer）と Raft 面（Raft ALPN + redb 永続化）を
  開く。`--bootstrap` で初回のみ `initialize_single` する。
- データ面の accept ループをデーモン側で回す。accept しないとサーバの認証確認が
  返らずダイヤルがハングする（E2E デバッグで判明）。受理した接続は保持し、
  失効時は `publish_snapshot` 経由で閉じる。
- `PackageSync`（`qorynth-node/src/package_sync.rs`）: パッケージと peers ファイルを
  ポーリングし、署名検証済みの差分を適用する。raft 信頼の再公開、peer アドレス更新、
  リーダー上での `ensure_voter` 昇格、失効の Raft コミットまで自動化。自己失効は
  スキップし、パッケージの巻き戻しは警告して無視する。
- `QuicNetwork` のハンドルを `MembershipNode` に保持し、`set_raft_peer` /
  `remove_raft_peer` で実行時更新できるようにした。
- `qorynth cluster bootstrap`: init + 創設者発行 + 登録を一括で行う。
- 検証: `daemon.rs`（2 プロセス E2E。創設→承認→昇格→データ面開通）、
  `package_sync.rs`（昇格・失効コミット・収束の単体）。
- 運用上の注意: テストの子プロセスは Drop で必ず kill する。失敗パスで `?` すると
  リークし、固定ポートや Raft メッセージを奪い合って次回実行が不安定になる。
  ポートはテストごとに動的確保する。

## voter 離脱の自動化（P2-8 補完）

- `MembershipNode::ensure_removed(id, timeout)` を追加（`ensure_voter` の対称）。
  リーダー上で呼び、voter 集合から外す。`InProgress` は期限までリトライし、
  リーダー喪失は `NotLeader` で即失敗する。最後の 1 voter は `LastVoter` で拒否する
  （空集合は openraft がそもそも受け付けない）。
- `PackageSync` が失効エントリを Raft へコミットするだけでなく、Active エントリの
  残っていない失効メンバーを voter からも外す。葉ローテーション中
  （旧 Revoked + 新 Active）は voter を維持する。自己離脱は対象外で警告のみ:
  ローカルノードは自分自身を stepdown させない（手動 decommission）。
- 検証: consensus `cluster.rs` に離脱・冪等・最終 voter 拒否のテスト、
  `package_sync.rs` の E2E に離脱の収束を追加。

## SAN cluster の強制と TPM テストの実実行（P2-8 補完）

- `SnapshotAuthorizer::authorize` が `verified.cluster != snapshot.cluster` を拒否する
  ようにした（`verify_leaf_chain` は SAN を解釈するが、呼び出し側が `None` を渡すと
  cluster の突合せが無かった）。role は従来どおり登録エントリと突合せする。
  これで `qorynth-signal/src/lib.rs` の `TODO(phase 2)` は解消:
  Register の node_id 照合は `server::process` が `IdentityMismatch` で実施済みで、
  残りの SAN cluster/role 検証が authorizer 側で揃った。`run()` の TODO コメントを
  実施箇所の記録に書き換えた（M2 バイナリの配線自体は将来作業）。
- `pki_authorization.rs` に他 cluster 葉の拒否テストを追加（同一ノード鍵・登録済み
  fingerprint でも SAN cluster が違えば拒否、正規 cluster は許可）。
- TPM の `#[ignore]` 2 件を disposable swtpm で実実行し、両方成功を確認:
  `persistent_identity_and_signing`、`tpm_key_is_issued_a_leaf_and_joins_the_snapshot`。
  手順の要点: `swtpm_setup --tpm2 --tpmstate DIR` は `--createek` **なし**で製造する
  （`--createek` は RSA EK を `0x81010001` に作り、テストのハンドル
  `DEFAULT_PERSISTENT_HANDLE + 1` と衝突して `HandleOccupied` になる）。
  起動は `swtpm socket --tpm2 --tpmstate dir=DIR --ctrl type=tcp,port=2322
  --server type=tcp,port=2321 --flags startup-clear`、
  `TCTI="swtpm:host=127.0.0.1,port=2321"` で `cargo test -p qorynth-tpm`。
  テストは永続ハンドルを退避しないため、再実行には state の作り直しが必要。
  2 つのテストバイナリは別ハンドル（+1 / +7）なので並列実行できるが、
  確実なら `--test` ごとに分けて実行する。

## フェーズ2 closure（2026-12-09）

- 終了条件の照合: mTLS証明書管理（P2-1/P2-2: `qorynth-pki`＋CLI `ca`）、
  TPM ノードID（P2-3: provision/restore＋swtpm 実実行 2 件）、
  追加/削除プロトコル（P2-6: package 署名＋request/approve、P2-8: 常駐デーモン＋
  PackageSync、voter 離脱の自動化）、Raft 同期（P2-4: QUIC RPC＋redb 永続化＋
  スナップショット転送、P2-7: AuthorizationSync＋Signal 反映＋SAN cluster 強制）。
  いずれも実装・テスト・文書化済み。
- ワークスペース全体の最終検証: `CARGO_BUILD_JOBS=1` で全 12 クレートの
  `cargo test` が成功（失敗 0。TPM の `#[ignore]` 2 件は別途 swtpm で実実行し成功）。
  `cargo clippy --workspace --all-targets -- -D warnings` も警告なし。
- `docs/development-plan.md` のフェーズ2タスク 4 件を `[x]` に更新し、検証証跡を記載。
- 残る既知の制限（フェーズ2の範囲外・将来作業）:
  - 実機 TPM での検証は未実施（swtpm のみ）。盗難耐性・署名性能の実測は実機が必要。
  - 実環境の NAT 種別調査と relay 要否判断は未了（フェーズ1からの継続）。
  - M2 バイナリ（`qorynth-signal` の引数処理と `SignalServer::run` 配線）は未実装。
  - 自己離脱（ローカルノードの stepdown）は手動 decommission のまま。
