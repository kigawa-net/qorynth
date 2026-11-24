# qorynth-proto

ノードと Signal が共有するフェーズ1のプロトコルライブラリです。公開鍵の識別、候補とメッセージの型、署名、フレーミングを提供します。ストリームの入出力は呼び出し側が担当します。

- `NodeId` は DER SPKI 全体の SHA-256 です。表示は小文字の16進数、比較はダイジェストのバイト順です。
- レコード、Connect、Accept の署名は、それぞれ `qorynth/peer-record/v1`、`qorynth/connect/v1`、`qorynth/accept/v1` の ASCII バイト列、NUL 1 バイト、postcard 本文を連結したバイト列に対する ECDSA P-256/SHA-256 の ASN.1 DER 署名です。SPKI は非圧縮 P-256 公開点を使用します。
- `verify_*` は受信した本文バイト列を検証し、送信元 ID を SPKI に結び付けてから、検証済みの本文を返します。呼び出し側はその ID をメンバーシップや接続上の認証情報と照合します。
- Signal は署名済み Connect の外側に `expires_secs` を付けます。ノードの送信時は 0 を使い、受信側は認証済みの Signal から届いた値にローカルの上限を適用します。Connect の再送対策には、署名済みの `seq` の検査と `NonceCache` を組み合わせます。
- フレームは postcard ペイロード長をビッグエンディアンの u32 で先頭に付けます。各呼び出しでペイロード上限を指定します。IPv6 アドレスはポート、フロー情報、スコープ ID を保持します。
- v1 の構造体のフィールド順と enum のバリアント順は wire format の一部です。

フェーズ1 の決定事項と M0 の実装範囲は [phase1-decisions.md](../../docs/phase1-decisions.md) を参照してください。
