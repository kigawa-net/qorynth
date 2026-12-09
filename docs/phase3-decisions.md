# フェーズ3判断記録 — 3-of-5 端末承認

設計の根拠は `docs/seal-authentication.md` §5（承認端末の認証）と
`docs/architecture.md` §1.4・§2.2。実装コードに認証情報・秘密値は含めない。

## P3-1: 承認プロトコルのコア（型・検証・クォーラム判定）

- 共有型は `qorynth-proto::approval`（`DeviceId`＝資格情報 SPKI の SHA-256、
  `ApprovalTier` 4 段階、`ApprovalOperation` と対応 tier、
  `ApprovalChallenge`、`WebauthnAssertion`、`ApprovalCert`、
  `RecoveryApproval`/`RecoveryKeySet` 2-of-3）。
- チャレンジハッシュは `SHA256("qorynth/approval-challenge/v1" ‖ postcard(challenge))`。
  端末はこの 32 バイトを WebAuthn clientData の challenge に入れる。
  ハッシュが全フィールドをカバーすることは単体テストで確認
  （operation / parameters / target_ids / device_set_version / raft_index /
  nonce / not_after の各変異で変化）。
- 新規依存なし。base64url（パディングなし）と clientData の最小 JSON 読取りは
  自前実装にし、監査面を狭く保つ（clientData は機器生成の平坦な形式のみ読む）。
- `qorynth-approval`（lib 化、main は空スタブのまま）:
  `DeviceRegistry`（登録・suspend・検証）、`UsedNonces`、`Evaluation`。
- 登録ポリシー: `BE`（Backup Eligible）透過の資格情報は登録・投票とも拒否、
  AAGUID 許可リストは空なら全拒否（fail-closed）、重複資格情報・重複鍵の拒否、
  空ラベル拒否。 attestation チェーン検証（ベンダーメタデータ照合）は将来作業。
  儀式ツールが検証済みの `aaguid`/`backup_eligible` を渡す前提を型に記録した。
- 投票の検証順: auth_data 構文 → `rpIdHash == SHA256(rp_id)` → UV 必須 →
  BE 拒否 → clientData（type・challenge 一致・origin 許可）→ 資格情報の登録確認 →
  suspend 確認 → ES256 署名検証（ring、`auth_data ‖ SHA256(client_data)`）→
  カウンタ単調性。未知・suspend の資格情報は証明書全体を拒否する。
- カウンタ則: `last != 0 && new <= last` で拒否（複製疑い）。
  常時 0 の認証器は初回以降も通る（検知不能な旨を文書化、BE=0＋端末固定で緩和）。
  同一資格情報の重複 assertion は検証前に除去し、自己の複製検知を誤爆させない。
- nonce はクォーラム成立時に消費する。未達の証明書は nonce を焼かないため、
  同じ challenge ハッシュへの追加入力（新しい assertion の追加）で段階的に
  集票できる。リレーは信頼しないので、重複提出・早期提出は可用性にしか影響しない。
- デバイス集合の変更（登録・suspend・unsuspend）は常に version を進め、
  進行中の承認を無効化する（設計 §5.2 のとおり）。
- 復旧鍵は Tier D 代替として 2-of-3 の独立鍵の署名列を数えるだけ
  （閾値暗号は使わない）。challenge ハッシュへの直接署名、nonce・期限・版も共通検査。
- 検証: `qorynth-approval/tests/approval_quorum.rs` 7 件（合成 assertion。
  ring の P-256 鍵を認証器の代役にし、署名入力は本物と同じ）。
  2 票/3 票の境界、重複・suspend の除外、期限・版・nonce 再利用・tier 不一致、
  origin・UV・BE・challenge・署名・カウンタの偽造拒否、Tier D の 3 票失敗・
  4 票成功・復旧鍵 1/2 の境界。`UsedNonces` の postcard 往復（永続化準備）。

## P3-2: 承認状態の永続化（redb）

- `qorynth-approval/src/store.rs` に `ApprovalStore` を追加（`store_redb` と同型）。
  1 ファイルに `device_set`＋`nonces`（META テーブル、単一トランザクションで原子保存）、
  受理済み `ApprovalCert`（CERTS テーブル、キーは postcard 符号化の SHA-256）。
- 同じ challenge への追加入力は符号化が変わるため別キーで保存され、
  先に受理した記録を上書きしない（監査証跡として残る）。
- 再起動後の見え方: 保存した版・suspend 状態・使用済み nonce がそのまま戻る。
  未保存の比較的新しい状態は失われるが、fail-closed（古い版に束縛された承認は
  `StaleDeviceSet` で拒否される）なので安全性は落ちない。
- 検証: `tests/approval_store.rs` 3 件（空読み・往復再開・suspend の可視性）。
- redb 5.0 の操作はエラーの型が操作ごとに異なる（`DatabaseError` /
  `TransactionError` / `TableError` / `CommitError` …）ため、文字列化した
  単一 `Database(String)` 変種に畳む方針（`store_redb` は openraft の
  `StorageError` に畳んでいる）。

## P3-3: CLI による端末集合ファイルの運用

- `qorynth device` コマンドを追加（`member` と同型のファイル駆動）:
  `init`（空集合＋ポリシー作成）、`enroll`（資格情報の登録。`--backup-eligible`
  を付けると fail-closed で拒否される）、`suspend`/`unsuspend`（版上げを伴う隔離）、
  `list`、`verify`（証明書ファイルのワンショット検証。tier は operation から決定。
  リプレイ保護の権威はノード側の永続 nonce であり、ワンショットである旨を表示する）。
- ライブラリ側の追加: `ApprovalPolicy` に Serialize 導出、
  `DeviceSetFile { policy, set }`（postcard 符号化・復号）、
  `DeviceRegistry::from_parts`（ファイルからの再構築）。
- 検証: `qorynth-cli/tests/device.rs`（バイナリ経由 E2E。
  init→enroll→list→BE拒否→suspend→unsuspend→Lock証明書のverify成功→
  suspend後の同一証明書は `StaleDeviceSet` で拒否）。
- `AAGUID` の CLI 形式は 32 桁小文字 hex（テスト値は `test-auth-000001` の符号化）。

## ノード直結の承認投入口（architecture §2.2 の未解決事項への回答）

- 決定: ノード直結の投入口を設ける。理由: 承認の検証はノード側が独立に行い、
  リレー（Signal・approval サービス）は信頼点ではないため、経路を増やしても
  信頼の構造は変わらない。Signal 全停止＋全台再起動でも、既知アドレスへの
  直接投入で有効化できる（可用性の向上のみ、安全性は不変）。
- 実装はフェーズ4の状態機械と合わせて行う（投入口＝Raft 提案の受付であり、
  適用関数の再検証と一体で設計する必要があるため）。

## P3-4: attestation 検証（packed 自己署名形式）

- `qorynth-approval/src/attestation.rs` に `verify_packed_self_attestation` を追加。
  儀式が提出する `attestationObject`＋`SHA-256(clientDataJSON)` を検証し、
  AAGUID・資格情報 ID・P-256 公開鍵・BE フラグを取り出す。
- 対応形式は `packed` の自己 attestation のみ（x5c は 1 枚の自己署名証明書）。
  他形式（`none`、`fido-u2f`、Apple 匿名、ECDAA 等）は `UnsupportedFormat` で拒否。
- 検証内容: CBOR 構造（`fmt`/`authData`/`attStmt.alg==-7`/`sig`/`x5c`）、
  authData 構文と AT フラグ、COSE_Key（EC2・ES256・P-256・32B の x/y）、
  x5c[0] の SPKI が資格情報鍵と一致すること、x5c[0] の自己署名、
  `authData ‖ clientDataHash` への ES256 署名（ring）。
- CBOR は WebAuthn が出す確定長サブセットのみ読む自前実装
  （uint/neg/bytes/text/array/map/bool/null。不確定長・巨大値は拒否）。
  監査面を狭く保つため汎用 CBOR クレートは使わない。
- BE フラグは検証結果として取り出し、登録ポリシー（既存の拒否則）に渡す。
  証明書の自己署名も検証するが、安全性の根拠は attestation 署名と鍵一致にある
  （x5c は鍵の運搬経路にすぎない）。
- `device enroll` に `--attestation FILE --client-data-hash HEX` モードを追加。
  手動の `--credential-id/--spki/--aaguid` とは排他。証明書の検証失敗は
  fail-closed で登録しない。
- 検証: `tests/attestation.rs` 2 件（合成セレモニー: ring 鍵＋rcgen 自己署名＋
  手作り CBOR。成功→登録、形式違い・切詰め・別セレモニー・鍵不一致の拒否）、
  CLI のゴミ attestation 拒否経路。
- 残る制限: 実機の AAGUID 運用値・ベンダーメタデータ照合・他 attestation 形式は
  未対応。実端末での E2E も未了（合成 assertion で代替中）。

## 残件（フェーズ4へ引き継ぎ）

- Raft への組込み（適用関数の再検証）はフェーズ4の状態機械と合わせて設計する。
- ノード直結の承認投入口の実装（上記決定に基づく。Raft 提案の受付として実装）。
- 実機 WebAuthn（AAGUID 許可リストの運用値、attestation 形式・検証ライブラリ、
  RP ID ドメイン保全）は【要確認】のまま。テストは合成 assertion で代替する。
