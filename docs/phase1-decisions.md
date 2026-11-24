# フェーズ1の決定事項

M0 では共有プロトコル、設定型、既存 transport との接続、Signal の起動入口を整備する。

| ID | フェーズ1の決定 | M0 の実装範囲 |
| --- | --- | --- |
| D1 | 非公開ライブラリ `qorynth-proto` にノードと Signal の共有型、署名、エンコードを置く。transport の `PeerId` は `NodeId` の型エイリアスとする。 | 共有クレートを追加し、T1 の ID API を維持。 |
| D2 | Signal の Register 受理には、mTLS 証明書由来の ID と署名検証済みレコードの `node_id` の一致を要求する。チェーン検証と静的許可リストによるメンバーシップ照合は transport の verifier が担う。SAN URI の cluster/role 照合はフェーズ2で行う。 | 既存 verifier を維持。Register は M2、SAN URI 照合は Signal に TODO を記録。 |
| D3 | ダイヤルごとに ClientConfig を作り、期待する `node_id` を verifier に束縛する。 | T1 で実装済み。TLS 1.3 固定、0-RTT 無効化を維持。 |
| D4 | `seq` はノード側の永続 `u64` カウンタとし、TTL は受信時刻を起点とする。同一 `seq` で本文が異なる場合は、受信した本文バイト列の SHA-256 が辞書順で大きい方を採用する。跳躍上限は設定可能で既定 100000。上限を超えるレコードは `Rejected` とし、トゥームストーンは適用できる。 | `seq`、TTL、トゥームストーン、本文ハッシュ、上限設定、拒否応答の型を追加。永続化、TTL 管理、競合解決と跳躍判定は後続実装。 |
| D5 | postcard ペイロードにビッグエンディアンの u32 長さ接頭辞を付ける。要求ごとに双方向ストリーム1本を使い、応答を同じストリームで返す。Signal からの push は長期の単方向ストリームを使う。 | フレーミングとメッセージ型を追加。ストリーム処理は後続実装。 |
| D6 | 決定的なエンコードに postcard を使う。v1 のフィールド順とバリアント順を固定する。 | postcard でエンコードし、署名検証は受信した本文バイト列に対して行う。 |
| D7 | ring の `ECDSA_P256_SHA256_ASN1` で検証する。署名は `RecordSigner` 経由とし、フェーズ1は ring、後続で TPM の署名器を差し込めるようにする。 | 3種類の署名に別々の v1 ドメインを使用。Connect の相対期限は Signal が認証済み経路の配信時に付与し、ノード署名の対象は送信元、宛先、nonce、seq、候補とする。 |
| D8 | StateStore は権限 `0600` のファイルと fsync で永続化する。redb の採用は後続フェーズで扱う。 | StateStore は後続実装。 |
| D9 | フェーズ1では mDNS を実装しない。 | mDNS の実装なし。 |
| D10 | フェーズ1では未決・保留 | |
| D11 | フェーズ1では未決・保留 | |
| D12 | keep-alive 7 秒、idle 25 秒、heartbeat 20 秒、レコード TTL 60 秒、プローブ間隔 150 ms、プローブ上限 7 秒、Connect 有効期限 30 秒。いずれも設定可能にする。 | `ProtocolConfig` で既定値を提供。コンシューマーでの設定の適用は後続実装。 |
| D13 | フェーズ1では未決・保留 | |
| D14 | 候補に `Loopback`、`Lan`、`PodPrivate`、`Global`、`LinkLocal` の scope を持たせる。 | `CandidateScope` と `Candidate` を追加。 |
| D15 | ALPN は `qorynth-p2p/1`（ノード間汎用）、`qorynth-signal/1`、`qorynth-signal-sync/1`。 | 3種類の定数を共有し、既存の P2P 接続は `qorynth-p2p/1` を使用。 |
| D16 | フェーズ1では未決・保留 | |
| D17 | フェーズ1では未決・保留 | |
| D18 | 失効による強制切断は `close_revoked` API で行う。失効イベントのトリガーはフェーズ2で実装する。 | 認証済みピア ID が一致した接続を明示的に閉じる API を提供。 |
| D19 | フェーズ1では未決・保留 | |
| D20 | フェーズ1では未決・保留 | |
| D21 | フェーズ1では未決・保留 | |
