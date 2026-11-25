# フェーズ1の決定事項

M0 で決めた事項に、T1〜T5 の実装で確定した値を反映した。「未決」と書いたものは、フェーズ1 では決めていない。値の根拠は実装（`qorynth-proto` の `ProtocolConfig` など）で、Signaling の詳細は [signaling-protocol.md](signaling-protocol.md)。

| ID | フェーズ1の決定 | 実装状況・確定した値 |
| --- | --- | --- |
| D1 | 非公開ライブラリ `qorynth-proto` にノードと Signal の共有型、署名、エンコードを置く。transport の `PeerId` は `NodeId` の型エイリアスとする。 | 実装済み。 |
| D2 | Signal の Register 受理には、mTLS 証明書由来の ID と署名検証済みレコードの `node_id` の一致を要求する。チェーン検証と静的許可リストによるメンバーシップ照合は transport の verifier が担う。SAN URI の cluster/role 照合はフェーズ2で行う。 | Register・Connect・Accept とも、本文の送信者が接続の NodeId と一致しなければ `Rejected(IdentityMismatch)`。Connect・Accept の宛先がメンバーシップに含まれなければ `Rejected(Unauthorized)`。SAN URI 照合は未実装（フェーズ2）。 |
| D3 | ダイヤルごとに ClientConfig を作り、期待する `node_id` を verifier に束縛する。 | 実装済み。TLS 1.3 固定、0-RTT・セッション再開とも無効。CertificateVerify は ECDSA P-256 に固定。 |
| D4 | `seq` はノード側の永続 `u64` カウンタとし、TTL は受信時刻を起点とする。同一 `seq` で本文が異なる場合は、受信した本文バイト列の SHA-256 が辞書順で大きい方を採用する。跳躍上限は設定可能で既定 100000。上限を超えるレコードは `Rejected(Stale)` とし、トゥームストーンは適用できる。 | 実装済み。**跳躍上限 100000**（`max_seq_jump`）。**トゥームストーンは TTL × 5（既定 300 秒）保持**。同一本文の再送は TTL を延長しない。永続化は D8。Connect も `StateStore` から採番し、Signal は送信元ごとに最後に受理した値より小さい `seq` を拒否する。 |
| D5 | postcard ペイロードにビッグエンディアンの u32 長さ接頭辞を付ける。要求ごとに双方向ストリーム1本を使い、応答を同じストリームで返す。Signal からの push は購読ストリームを使う。 | 実装済み。push は `Subscribe` で開いたまま維持する**双方向**ストリーム（M0 の「長期の単方向ストリーム」から変更）。最大フレームは node ↔ Signal 64 KiB、Signal 間 1 MiB。**レート制限は 10 秒に 50 要求**（ノードごと）、要求の受信猶予 10 秒、push キュー 64。 |
| D6 | 決定的なエンコードに postcard を使う。v1 のフィールド順とバリアント順を固定する。 | 実装済み。署名検証は受信した本文バイト列に対して行う。 |
| D7 | ring の `ECDSA_P256_SHA256_ASN1` で検証する。署名は `RecordSigner` 経由とし、フェーズ1は ring、後続で TPM の署名器を差し込めるようにする。 | 実装済み。3種類の署名に別々の v1 ドメイン（`qorynth/peer-record/v1`、`qorynth/connect/v1`、`qorynth/accept/v1`）。Connect の相対期限は Signal が配信時に付与し、ノード署名の対象外。TPM 署名器（`qorynth-tpm`）の TLS・レコード署名への統合はフェーズ2。 |
| D8 | StateStore は権限 `0600` のファイルと fsync で永続化する。redb の採用は後続フェーズで扱う。 | 実装済み（`FileStateStore`。一時ファイル + fsync + rename、マジック・スキーマ版・SHA-256）。redb は未決（後続フェーズ）。 |
| D9 | フェーズ1では mDNS を実装しない。 | 実装なし。 |
| D10 | フェーズ1では未決・保留 | 未決 |
| D11 | フェーズ1では未決・保留 | 未決 |
| D12 | keep-alive 7 秒、idle 25 秒、heartbeat 20 秒、レコード TTL 60 秒、プローブ間隔 150 ms、プローブ上限 7 秒、Connect 有効期限 30 秒。いずれも設定可能にする。 | 実装済み（`ProtocolConfig`）。ダイジェスト間隔 15 秒、同期の再ダイヤル 100 ms〜5 秒、`MuxSocket` のプローブ受理 50/s（バースト 50、セッションごと 1024）も既定値として実装。**実環境での計測による調整は未決**。 |
| D13 | フェーズ1では未決・保留 | 未決 |
| D14 | 候補に `Loopback`、`Lan`、`PodPrivate`、`Global`、`LinkLocal` の scope を持たせる。 | 実装済み。Connect / Accept の候補は最大 8 件、ループバック・リンクローカル等はプローブ対象から除外。 |
| D15 | ALPN は `qorynth-p2p/1`（ノード間汎用）、`qorynth-signal/1`、`qorynth-signal-sync/1`。 | 実装済み。 |
| D16 | フェーズ1では未決・保留 | 未決 |
| D17 | フェーズ1では未決・保留 | 未決 |
| D18 | 失効による強制切断は `close_revoked` API で行う。失効イベントのトリガーはフェーズ2で実装する。 | `close_revoked` と `PeerEndpoint::revoke`（`set_members` と併用）を提供。失効イベントの発行はフェーズ2（未決）。 |
| D19 | フェーズ1では未決・保留 | 未決 |
| D20 | フェーズ1では未決・保留 | 未決 |
| D21 | フェーズ1では未決・保留 | 未決 |

### フェーズ1 で未決のまま残るもの

- relay の要否（実環境の NAT 種別調査の結果で決める。既定オフ）。
- 実環境でのタイミング値（keep-alive、TTL、プローブ間隔、レート制限）の調整。
- Signal のレコード永続化、Connect / Accept の配信保証。
- ハイブリッド PQ 鍵交換。
- 上の表で「未決」と書いた D10・D11・D13・D16・D17・D19〜D21。

## 接続層の強化

- `PeerEndpointConfig::set_members` で信頼済みのメンバー一覧を差し替え、`members` で現在のスナップショットを取得する。設定のクローンとバインド済みエンドポイントで一覧を共有し、送信側の接続前チェック、双方の TLS 証明書検証、認証済み接続の登録時に最新の一覧を参照する。
- 失効を適用する側は ID を一覧から除外し、対象の各エンドポイントで `PeerEndpoint::revoke(peer_id, code)` を呼ぶ。これにより新規接続を拒否し、既存の接続を指定のアプリケーションエラーコードで閉じて登録を解除する。失効イベントの発行は上位層が担う。通常の切断でも終了通知によって登録を解除する。ストリームの利用中は認証済み接続ハンドルを保持し、ハンドルを破棄すると接続が閉じる。
- keep-alive と idle timeout の既定値は `qorynth_proto::ProtocolConfig` の 7 秒と 25 秒を使う。双方に設定して NAT による経路の失効を抑え、応答の途絶えた経路を検知する。QUIC が適用する idle timeout は接続両端の設定で決まる。
- 受信側が許可する同時ストリーム数の既定は双方向 16 本、単方向 2 本。サーバーからクライアントへの最初の単方向ストリームを、mTLS のクライアント認証完了を示す空の FIN に使う。既定のフロー制御ウィンドウは接続受信 1 MiB、ストリーム受信 256 KiB、接続送信 1 MiB。時間と上限はすべて `PeerEndpointConfig::with_transport_config` で設定できる。
- エンドポイントごとに同一 (NodeId, ALPN) の認証済み接続を 1 本に収束させる（Signal 接続が P2P 接続を追い出すことはない）。両端が共通の TLS exporter 値を比較し、大きい方を残して他方をアプリケーションエラーコード `0x100` で閉じる。同時ダイヤルでも両端が同じ接続を選べる。
- TLS 1.3 の CertificateVerify は ECDSA P-256（SHA-256）に固定する。証明書チェーンの署名は WebPKI と ring が対応するアルゴリズムで検証し、チェーンの発行アルゴリズムはクラスタ CA の発行ポリシーで管理する。
- 全 ALPN で、サーバーからクライアントへの最初の単方向ストリーム 1 本をクライアント認証完了の通知用に予約する。サーバーは認証後に空の FIN を送り、クライアントは受信後に接続を利用できる。公開 API がアプリケーションに提供するのは双方向ストリーム。
