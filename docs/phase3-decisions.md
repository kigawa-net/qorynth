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

## 残件（P3-2 以降）

- 承認状態の永続化: `DeviceSet`＋`UsedNonces`＋受理済み証明書の redb 格納
  （`store_redb` と同型）。`UsedNonces` は `Vec` 保持にして postcard 往復を確認済み。
- Raft への組込み（適用関数の再検証）はフェーズ4の状態機械と合わせて設計する。
- CLI: 端末登録ファイルの運用コマンド（`member` と同型の file 駆動を想定）。
- 未解決（architecture.md §2.2）: 「Signal 全停止＋全台再起動で承認経路が失われる」
  問題。P3-1 時点の判断案: ノード直結の承認投入口を設ける（検証はノード側なので
  経路を増やしても信頼点は増えない）。P3-2 で確定し、必要なら `qorynth-node` に
  投入口を追加する。
- 実機 WebAuthn（AAGUID 許可リストの運用値、attestation 形式・検証ライブラリ、
  RP ID ドメイン保全）は【要確認】のまま。テストは合成 assertion で代替する。
