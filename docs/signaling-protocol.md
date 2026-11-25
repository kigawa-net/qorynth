# Signaling プロトコル仕様 — Qorynth（バージョン 1）

> **状態:** フェーズ1（T1〜T5）の実装に対応する仕様。実装が正本であり、本書は実装済みの挙動だけを記す。
> **実装:** 型・署名・フレーミングは `qorynth-proto`、サーバーは `qorynth-signal`、ノード側クライアントは `qorynth-node`（`signal_client.rs`、`puncher.rs`）。
> **関連:** [P2P 通信層設計](p2p-transport.md)（§3 設計方針）/ [NAT Traversal](nat-traversal.md) / [フェーズ1の決定事項](phase1-decisions.md)

Signaling は**アドレス交換と接続の仲介だけ**を行う信頼できない仲介者である。認証と認可の最終判断はデータ経路の mTLS が行う（p2p-transport.md §3.2）。本書中の IP アドレスとホスト名は例示であり、`192.0.2.0/24`、`2001:db8::/32`、`example.com` の範囲に限る。

## 1. 構成

```
 node ──(ALPN qorynth-signal/1)──► Signal A ◄─(ALPN qorynth-signal-sync/1)─► Signal B
 node ──(ALPN qorynth-signal/1)──► Signal B ◄─(ALPN qorynth-signal-sync/1)─► Signal C
 node ──(ALPN qorynth-signal/1)──► Signal C ◄─(ALPN qorynth-signal-sync/1)─► Signal A
```

- Signal は 3 台の対等なレプリカ（リーダーなし）。各ノードは全 Signal に接続し、全 Signal へ同じレコードを登録する。
- メッセージ型は 3 つの enum（`ClientMsg`、`ServerMsg`、`SyncMsg`）で、`qorynth-proto` に定義されている。

## 2. ALPN と接続

| ALPN | 用途 | ダイヤル側 → 受付側 |
|---|---|---|
| `qorynth-signal/1` | ノードから Signal への要求と push | node → Signal |
| `qorynth-signal-sync/1` | Signal 間のレプリカ同期 | NodeId の小さい Signal → 大きい Signal |

（ノード間の汎用データ経路は `qorynth-p2p/1`。本書の対象外。）

**接続。** QUIC + TLS 1.3 の mTLS（p2p-transport.md §2・§5.1）。ダイヤル側は接続先 Signal の NodeId を指定し、証明書がそれと一致しない接続は成立しない。双方とも相手がメンバー（許可リスト）であることを確認する。Signal は `qorynth-signal/1` と `qorynth-signal-sync/1` を受け付ける。認証完了は、受付側が送る空の単方向ストリーム（FIN）で通知される（p2p-transport.md §2.4）。このため、アプリケーションが使えるのは認証完了後の双方向ストリームだけである。

**認証済み ID。** Signal が要求を処理する際の「送信者」は、メッセージ内の主張ではなく、**接続の mTLS で確認された NodeId** である。

**`qorynth-signal-sync/1` の追加条件。** 同期未設定の Signal は、この ALPN の接続をコード `0x200` で閉じる。設定された Signal ピア以外の NodeId は、mTLS を通ってもコード `0x202` で閉じる。

**接続の期限。** keep-alive 7 秒、idle timeout 25 秒、受信側が許可する同時双方向ストリーム 16 本（p2p-transport.md §2.3）。

**ノード側の再接続。** 接続が切れたら 100 ms から始め、失敗のたびに 2 倍にして最大 5 秒の間隔で再接続する。5 秒以上続いた接続のあとは 100 ms に戻す。

## 3. フレーミングとエンコード

| 項目 | 内容 |
|---|---|
| エンコード | postcard。フィールド順と enum のバリアント順は v1 で固定。バリアントの追加は末尾にだけ行う |
| フレーム | **ビッグエンディアンの `u32` による長さ（ペイロードのバイト数）** + postcard ペイロード |
| 最大ペイロード | node ↔ Signal は 64 KiB（Signal の `max_frame`、ノードの固定値）。Signal 間は 1 MiB（`SyncConfig::max_frame`） |
| 検査 | 長さが最大値を超えるフレームはエラー。ペイロードの後ろに余りがあるとエラー（`decode_exact`）。不完全なフレームは追加データを待つ |
| ストリーム | **要求 = 双方向ストリーム 1 本**（1 フレームの要求 → 同じストリームで 1 フレームの応答 → 応答側が FIN）。**push = 購読ストリーム**（`Subscribe`）。**Signal 間 = 双方向ストリーム 1 本**に `SyncMsg` を双方向で連続して流す |

`SocketAddr` はフィールドごとに専用のエンコードを使う（`enum { V4(ip, port), V6(ip, port, flowinfo, scope_id) }`）。serde 標準の表現は IPv6 の `flowinfo` と scope ID を落とすため。

不正なフレーム・期限切れの要求（Signal が要求フレームを受け取るまでの猶予は 10 秒）には、Signal は応答を返さずストリームを閉じる（警告ログのみ）。

## 4. メッセージ一覧

### 4.1 共通型

postcard では、enum は宣言順の添字（0 から）で符号化される。

| 型 | 内容 |
|---|---|
| `NodeId` | 32 バイト。証明書（および署名鍵）の DER SubjectPublicKeyInfo の SHA-256。バイト列の順序で大小を比較する（役割規則・同期のダイヤル側決定に使う） |
| `Role` | `Node`(0) / `Seal`(1) / `Signal`(2) |
| `CandidateKind` | `Host`(0) / `Reflexive`(1) / `Relay`(2) |
| `CandidateScope` | `Loopback`(0) / `Lan`(1) / `PodPrivate`(2) / `Global`(3) / `LinkLocal`(4) |
| `Candidate` | `kind`、`scope`、`addr: SocketAddr`、`priority: u16`、`observed_by: Option<NodeId>`（そのアドレスを観測した Signal） |
| `PeerRecordBody` | `node_id`、`role`、`seq: u64`、`candidates: Vec<Candidate>`、`ttl_secs: u32`、`tombstone: bool` |
| `SignedRecord` | `body: Vec<u8>`（`PeerRecordBody` の postcard バイト列そのもの）、`spki: Vec<u8>`、`signature: Vec<u8>` |
| `ConnectBody` | `from: NodeId`、`to: NodeId`、`nonce: [u8; 16]`、`seq: u64`、`candidates: Vec<Candidate>` |
| `SignedConnect` | `body`、`spki`、`signature`、**`expires_secs: u32`**（署名の対象外。§5・§6） |
| `AcceptBody` | `from`、`to`、`in_reply_to: [u8; 16]`（応答先の Connect の nonce）、`candidates` |
| `SignedAccept` | `body`、`spki`、`signature` |

### 4.2 `ClientMsg`（node → Signal。各要求は別の双方向ストリーム）

| # | バリアント | 内容 | 成功時の応答 | Signal の処理 |
|---|---|---|---|---|
| 0 | `Register(SignedRecord)` | 自分のレコードを登録・更新する | `Registered` | 署名と SPKI → `node_id` の一致を検証し、さらに**レコードの `node_id` が接続の NodeId と一致**することを要求（不一致は `Rejected(IdentityMismatch)`）。`seq` 規則・TTL でストアへ適用（§8.1） |
| 1 | `Lookup(NodeId)` | 指定ノードのレコードを引く | `Record(Option<SignedRecord>)` | 有効期限内の通常レコードのみ返す。トゥームストーン・期限切れ・未登録は `None`。応答は検証済みである必要はなく、**ノード側が署名と `node_id` を検証する** |
| 2 | `Connect(SignedConnect)` | 相手ノードへの接続要求を中継させる | `Acknowledged` | 署名、`from` と接続の NodeId の一致、`to` のメンバーシップ、送信者ごとの `seq` を検証。`expires_secs` に `connect_ttl`（30 秒）を上書きし、宛先ノードが購読中なら `IncomingConnect` を push、いなければ他 Signal へ転送（§8.2） |
| 3 | `Accept(SignedAccept)` | Connect への応答を中継させる | `Acknowledged` | 署名、`from` と接続の NodeId の一致、`to` のメンバーシップを検証。`IncomingAccept` を push、または転送 |
| 4 | `Observe` | この接続の送信元アドレスを教えてもらう | `Observed(SocketAddr)` | 接続の現在のリモートアドレスを返す。ノードはこれを reflexive 候補にする |
| 5 | `Subscribe` | この接続のストリームを push 用にする | `Acknowledged`、続けて push | ノードごとに購読は 1 つ。新しい購読が古い購読を置き換える。push キューは 64（満杯なら送信元に `Rejected(QueueFull)`） |

### 4.3 `ServerMsg`（Signal → node）

| # | バリアント | 内容 |
|---|---|---|
| 0 | `Registered` | `Register` を受理した（新規・更新・重複・同一 `seq` 競合のどちらが勝った場合も） |
| 1 | `Record(Option<SignedRecord>)` | `Lookup` の結果 |
| 2 | `Observed(SocketAddr)` | `Observe` の結果 |
| 3 | `Acknowledged` | `Subscribe` の成立、または `Connect` / `Accept` を配信（または転送）に回した |
| 4 | `Rejected(RejectReason)` | 拒否。ノードは受け取った理由をログに記録する |
| 5 | `IncomingConnect(SignedConnect)` | 購読ストリームへの push。自分宛の Connect。`expires_secs` は Signal が付けた相対寿命 |
| 6 | `IncomingAccept(SignedAccept)` | 購読ストリームへの push。自分宛の Accept |

| # | `RejectReason` | 条件 |
|---|---|---|
| 0 | `RateLimited` | 要求のレート制限を超過 |
| 1 | `Unauthorized` | Connect / Accept の宛先がメンバーシップに含まれていない |
| 2 | `IdentityMismatch` | 署名者の ID と本文の送信者、または本文の送信者と mTLS 接続の ID が不一致 |
| 3 | `Stale` | レコードまたは Connect の `seq` が古いか、レコードの `seq` が跳躍上限を超過 |
| 4 | `InvalidSignature` | 署名、SPKI、または署名済み本文が無効 |
| 5 | `NotSubscribed` | 宛先のローカル購読が終了したか、ローカル購読も利用可能な同期リンクもない |
| 6 | `QueueFull` | ローカルの push キュー、または利用可能な同期リンクの転送キューが満杯 |
| 7 | `Unsupported` | 処理できない要求（表現可能な範囲を超えるレコード期限など） |

`Rejected` のバリアント番号は 4 のまま。後続に理由の番号が必要なので、理由を持たない旧形式とは互換性がない。

`IncomingConnect` / `IncomingAccept` は購読ストリーム以外には現れない。ノードは受け取った push の署名と宛先（`to` が自分）を検証し、満たさないものを捨てる。

### 4.4 `SyncMsg`（Signal ↔ Signal。1 本の双方向ストリーム）

| # | バリアント | 内容 |
|---|---|---|
| 0 | `Digest(Vec<(NodeId, u64, [u8; 32])>)` | 保持する各エントリの `(node_id, seq, 本文の SHA-256)`。トゥームストーンも含み、期限切れは含まない。1 メッセージ 64 件まで |
| 1 | `Records(Vec<SignedRecord>)` | 署名つきレコード。1 メッセージ 64 件まで |
| 2 | `Want(Vec<NodeId>)` | 相手の現在のレコードを要求する |
| 3 | `ForwardConnect(SignedConnect)` | 別の Signal に購読しているノード宛の Connect の転送 |
| 4 | `ForwardAccept(SignedAccept)` | 同、Accept の転送 |

## 5. 署名とドメイン分離

| 項目 | 内容 |
|---|---|
| アルゴリズム | ECDSA P-256 / SHA-256、署名は ASN.1 DER。検証は ring（`ECDSA_P256_SHA256_ASN1`） |
| SPKI | DER の SubjectPublicKeyInfo。`id-ecPublicKey` + `prime256v1` + 非圧縮点（65 バイト）の形だけを受け付ける |
| 署名対象 | `ドメイン文字列 \|\| 0x00 \|\| body`。`body` は構造体の postcard バイト列**そのもの**（署名した人が作ったバイト列を、受信者は再エンコードせずに検証する） |
| ドメイン | レコード `qorynth/peer-record/v1`、Connect `qorynth/connect/v1`、Accept `qorynth/accept/v1`。種別を越えた流用ができない |
| 送信者の束縛 | 検証後に `body` をデコードし、**`NodeId::from_spki(spki)` が本文の送信者（レコードは `node_id`、Connect / Accept は `from`）と一致**することを確認する。署名者の SPKI だけでは、他人の ID を名乗れない |
| 署名器 | `RecordSigner`（`spki_der()` と `sign()`）。フェーズ1 は ring のソフトウェア実装（`RingSigner`）。TPM 署名器の統合はフェーズ2 |
| 署名の対象外 | `SignedConnect::expires_secs`。Signal が mTLS で保護された配信経路で付ける相対寿命であり、ノードの署名ではない。ノードは自分で上限を適用する（§6） |
| `seq` | レコードの `seq` は署名対象で、Signal が LWW に使う。`ConnectBody::seq` も署名対象で、Signal が送信者ごとの巻き戻し防止に使う（§6.2） |

## 6. 再送・期限・nonce・レート制限

### 6.1 レコードのハートビートと期限

| 項目 | 既定 | 内容 |
|---|---|---|
| ハートビート | 20 秒 | ノードは新しい `seq`（永続カウンタ）、host 候補、直近の観測による reflexive 候補、`record_ttl`（秒）を含むレコードに署名し、**全 Signal に同じバイト列**を `Register` する。続けて `Observe` で次の周期に使う観測アドレスを更新する。`seq` を永続化できないとその周期は送らない |
| レコード TTL | 60 秒 | レコードの寿命は **Signal が受信した時刻**から `min(ttl_secs, 60 秒)`。署名つきの発行時刻は使わない |
| トゥームストーン | TTL × 5（300 秒） | `ttl_secs` に関係なく保持する。古いレコードの再送による復活を防ぐ |
| 同一レコードの再登録 | — | 同じ `seq` と同じ本文は `Duplicate` で、TTL は延長されない（再送で寿命を延ばせない） |
| `seq` の跳躍上限 | 100000 | 現行 `seq` からこれを超えて増える通常レコードは `Rejected(Stale)`。トゥームストーンは除く |

host 候補はエンドポイントのバインド先を使う。ワイルドカードでバインドした場合は、Signal または既定経路への経路選択で得た非ループバックの送信元 IP と、エンドポイントのポートを使う。非ループバックの送信元 IP を取得できない周期は host 候補を省く。プライベート IP は `Lan` とする。reflexive 候補はアドレスごとに 1 件にまとめ、`observed_by` に観測した Signal のうち最小の NodeId を載せる。異なる 2 台以上の観測が一致した場合の優先度は 100、1 台のみの場合は暫定の 25、host は 50。host と reflexive は同じアドレスでもそれぞれ掲載する。

### 6.2 Connect / Accept の期限と nonce

| 項目 | 既定 | 内容 |
|---|---|---|
| Connect の寿命 | 30 秒（`connect_ttl`） | Signal が配信時に `expires_secs` へ書く。受信ノードは `min(expires_secs, connect_ttl)` を受信時刻に足して期限とする。`expires_secs` が 0 のものは期限切れとして拒否 |
| Connect の `seq` | ノードの `StateStore` から採番 | 各 Signal は送信元ノードごとに、キュー投入に成功した最後の値をメモリに保持する。それより小さい値は `Rejected(Stale)`。同じ値は再送でき、受信ノードが nonce を確認する。最後の値は Signal 間で同期せず、Signal の再起動で消える |
| nonce | 16 バイト乱数 | 要求ノードが Connect ごとに生成する。**受信ノード**が `(送信者, nonce)` を期限まで記憶し、重複を拒否する（重複は元の期限を延ばさない）。Signal は nonce を記録しない |
| 受信ノードの検査順 | — | ① 署名と SPKI ↔ `from` の一致 ② `to` が自分 ③ `from` が自分でなく、メンバーであること ④ nonce（未使用・期限内）。**すべて通るまでは Accept もプローブも送らない**。nonce は他の検査を通った場合にだけ記録する |
| Accept の対応付け | — | 要求ノードは送った Connect の nonce を「応答待ち」として保持する。`in_reply_to` が一致し、`from` が相手と一致し、`to` が自分で、`from` がメンバーである Accept だけを受け付け、一致した時点で「応答待ち」を消す（同じ Accept の再送は捨てられる）。応答待ちの上限は Connect の寿命（30 秒） |
| 再送 | — | Signal 側に再送機構はない。Connect が `Rejected`（宛先が未接続など）になった場合、ノードは次の Signal へ送る。すべて失敗なら `SignalUnavailable`。Accept が 30 秒以内に来なければ `Timeout`。再試行は呼び出し側 |

### 6.3 レート制限

| 項目 | 内容 |
|---|---|
| 方式 | ノード（接続の NodeId）ごとのトークンバケット。既定は **10 秒あたり 50 要求**（バースト 50、補充は 5 要求/秒） |
| 適用箇所 | 要求フレームを受け取った後、処理の前。`Register`・`Lookup`・`Connect`・`Accept`・`Observe`・`Subscribe` のすべてに適用 |
| 超過時 | `Rejected(RateLimited)` を返してストリームを閉じる。接続は維持される |
| 範囲 | Signal ごとに独立（レプリカ間で共有しない）。満杯に戻ったバケットは接続切断時に破棄する |
| その他の上限 | 要求フレーム 64 KiB、要求の受信猶予 10 秒、同時双方向ストリーム 16 本、push キュー 64 |

## 7. Connect / Accept のシーケンス

凡例: `I` = 要求ノード、`R` = 応答ノード、`S1`/`S2` = Signal。すべてのノードが全 Signal を購読している前提（購読していない Signal には配信できない）。

### 7.1 準備（定常状態）

```
node                                    Signal (各台)
 │── connect (ALPN signal/1, mTLS) ────────►│
 │◄──────── 認証完了（空の uni ストリーム FIN）│
 │── [bidi] Subscribe ───────────────────────►│  購読登録（ノードごとに 1 つ）
 │◄────────────────────────────── Acknowledged│  このストリームは開いたまま（push 用）
 │── [bidi] Register(SignedRecord) ──────────►│  20 秒ごと。全 Signal へ同じ本文
 │◄───────────────────────────────── Registered│
 │── [bidi] Observe ─────────────────────────►│
 │◄─────────────────────── Observed(外部アドレス)│  reflexive 候補の元になる
```

### 7.2 同じ Signal に両者が購読している場合

```
I                      S1                      R
│ 1. 直接ダイヤル（既知アドレス）を試す。成功すれば以降は不要（Signal を使わない）
│ 2. Connect を署名（from=I, to=R, nonce=N, seq, candidates=[I の候補]）
│── [bidi] Connect ──►│
│                     │ 署名・from==I・宛先メンバーシップ・seq を検証。expires_secs=30 を付ける
│                     │── [push] IncomingConnect ──►│ 署名・to・メンバー・nonce・期限を検証
│◄── Acknowledged ────│                              │ （失敗なら Accept もプローブも送らない）
│                     │◄──── [bidi] Accept ──────────│ in_reply_to=N, candidates=[R の候補]
│                     │      署名・from==R・宛先メンバーシップを検証    │◄ Acknowledged
│◄─ [push] IncomingAccept ─│
│ 3. N が応答待ちと一致、from==R、to==I を確認
│
│═══ 4. 同じ UDP ソケットでプローブ（セッション = N）══════════════════════════════►
│◄══ Ping/Pong を 150 ms 間隔で相互に送る（上限 7 秒）═══════════════════════════════│
│ 5. プローブが届いたら、NodeId の小さい側が QUIC クライアントとして
│    プローブの送信元へダイヤルし、大きい側は accept() で待つ
│═══ QUIC + mTLS（期待する NodeId を固定）══════════════════════════════════════════│
│ 6. mTLS が成功した接続だけを採用。プローブはどの時点でも相手の確認には使わない
```

### 7.3 R が別の Signal に購読している場合（転送）

```
I            S1                          S2                 R
│─ Connect ─►│ R の購読者が S1 にいない
│            │── SyncMsg::ForwardConnect ──►│ 署名を検証。expires_secs を付け直す
│            │   （全 sync リンクへ送る）   │── [push] IncomingConnect ──►│
│◄ Acknowledged（転送を 1 本以上のキューに積めた場合）                      │
│            │◄──── SyncMsg::ForwardAccept ─│◄──── [bidi] Accept ─────────│
│◄ [push] IncomingAccept ─────────────────────（以降は 7.2 と同じ）
```

- 転送は**ベストエフォート**。`ForwardConnect` の `Acknowledged` は転送キューに積めたことのみを意味し、到達保証ではない。S2 が R の購読を持たない、キューが満杯、リンクが切れている場合は黙って捨てられる。I は Accept が来ないことで 30 秒後に失敗を知る。
- 全 sync リンクへ送るのは、宛先が購読している Signal を送り側が知らないため。購読者を持つ Signal だけが配信する。
- 要求ノードは、`Rejected`（宛先が未接続・キュー満杯など）を返した Signal の次の Signal へ同じ要求を送る。最初に `Acknowledged` を返した Signal で打ち切る。

### 7.4 同時要求

互いが同時に相手へ Connect を送った場合は、**NodeId の小さい側の Connect を採用**する。大きい側はそれに Accept で答え、小さい側は大きい側の Connect を無視する（自分が出した Connect を優先する）。結果として QUIC クライアントは常に小さい NodeId になる。

## 8. 3 台構成での同期手順

実装は `qorynth-signal/src/sync.rs`、`registry.rs`。

### 8.1 レコードのストア（LWW）

`Register` と同期で受け取ったレコードは同じ規則で適用される。

1. 検証（署名・SPKI ↔ `node_id`・本文のデコード）に失敗 → 拒否。
2. 有効なエントリがない → 採用（跳躍上限の基準がないため）。
3. `seq` が小さい → `Stale`（`Register` には `Rejected(Stale)`）。
4. `seq` が同じ: 本文ハッシュが同じなら `Duplicate`（TTL は延長しない）。異なる場合は**ハッシュの大きい方**が勝つ。
5. `seq` が大きい → 採用。ただし通常レコードは現行から 100000 を超える跳躍なら拒否。トゥームストーンは常に採用できる。

最終状態は到着順に依存しない（跳躍上限の判定は、その時点のストアが基準になる点だけが例外）。

### 8.2 同期リンクと手順

1. **リンクの確立。** 2 台のうち NodeId の小さい方が `qorynth-signal-sync/1` でダイヤルし、双方向ストリームを 1 本開く（空のストアでも最初の `Digest` を送り、受付側が気づけるようにする）。大きい方は受け付けるだけ。許可リストにない相手は `0x202` で閉じる。切断後は 100 ms から最大 5 秒の間隔で再ダイヤルする。
2. **即時 Push。** `Register` でストアが変わった（新規採用、または同一 `seq` 競合で入力側が勝った）レコードを、全リンクへ `Records` で送る。
3. **ダイジェスト交換。** リンク確立直後と、以後 **15 秒**ごとに `Digest` を送る。受信側は自分の `(seq, 本文ハッシュ)` と比較する:
   - 自分が新しい（または同順位でハッシュが大きい）→ 該当レコードを `Records` で送る。
   - 相手が新しい、または自分にない → `Want` で要求する。
   - 相手が載せていないエントリは扱わない（相手が自分の `Digest` を受け取って `Want` する）。
4. **`Want` への応答。** 指定された各ノードの現在のエントリ（トゥームストーンを含む）を `Records` で返す。
5. **受信と再配信。** 受け取った `Records` は 8.1 の規則で適用する。**ストアが変わったものだけ**を、送信元以外のリンクへ再配信する。重複や負けは再配信しないので、メッシュを巡回して止まる。拒否されたレコード（署名不正・改ざんなど）は捨てる。
6. **接続仲介の転送。** `ForwardConnect` / `ForwardAccept` を受けたら署名を検証し、宛先ノードの購読があれば push する（`ForwardConnect` は `expires_secs` を付け直す）。それ以外は何もしない。
7. **キュー。** リンクごとの送信キューは 256。溢れた `Records` は捨て、次のダイジェストが修復する。`ForwardConnect` / `ForwardAccept` は修復されない。
8. **停止と再開。** `SyncControl::pause` / `resume` で同期リンクを閉じる・再開する（運用・テスト用。ノードへのサービスは続く）。

### 8.3 収束の確認（テスト）

`signal/tests/sync.rs`: 1 台への登録が他の 2 台へ届く。全リンクを止めて別々に更新した 3 台が再開後に収束する。偽造・改ざんレコードを sync ピアが送っても拒否される。別の Signal に購読するノードへ Connect / Accept が転送される。`signal/tests/cluster.rs`: 1 台を失っても登録・参照が続く。同一 `seq` の競合が全台で同じ結果になる。

## 9. 攻撃面と限界

Signal は信頼できない仲介者として設計されている。侵害された Signal、または不正なメンバーにできることは次のとおり。

| 攻撃 | 可否 | 説明 |
|---|---|---|
| 要求・push の破棄、遅延 | 可 | 可用性のみ。3 台に並行して登録・接続するため、1 台の破棄では止まらない |
| レコード・Connect・Accept の偽造・改ざん | 不可 | ノードの署名とドメイン分離で検出される。署名者の SPKI が本文の送信者 NodeId と一致しないものは拒否 |
| 他ノードへのなりすまし登録 | 不可 | Signal は `node_id` が接続の NodeId と一致する `Register` だけを受理する。同期経由でも署名で守られる |
| 偽アドレスの提示 | 可 | 受け手は mTLS で相手を確認するので、機密性・認証は損なわれない（接続が失敗するだけ） |
| 古い Connect の再送（リプレイ） | 緩和 | Signal は受理済みの `seq` より古い要求を拒否。受信ノードは nonce キャッシュと有効期限（30 秒）で検査 |
| 第三者宛プローブの誘導（反射） | 緩和 | Connect はメンバーの署名つきのものだけが処理される。プローブは 26 バイト固定・未登録セッションに無応答・50/s・セッションごとに上限（nat-traversal.md §7.1）。候補は無効なアドレスを除外し最大 8 件 |
| メンバーによる大量要求 | 緩和 | ノードごとのレート制限（既定 10 秒に 50 要求）、フレーム 64 KiB、同時ストリーム 16 |
| Signal 間のなりすまし | 不可 | `signal-sync` は mTLS 後にピア許可リストで照合する |
| 配信保証 | **なし** | 転送・push は保証しない。キュー満杯・未購読・切断で黙って捨てられる |
| 失効の即時反映 | **なし** | Signal は失効情報を持たない（メンバーシップは mTLS の許可リストが担う。フェーズ2 で Raft に接続） |
| トポロジの観測 | 可 | Signal は接続元アドレスとノードの稼働を知る。許容（p2p-transport.md §3.2） |

**既知の限界（フェーズ1）:**

- 同期は 3 台の完全メッシュを前提とする（再配信は送信元以外の全リンク）。Signal の台数を増やす場合は、再配信・ダイジェストの量を見直す必要がある。
- 同期中のパーティションではレコードが一時的に食い違う（収束後に解消）。
- Signal のレコードストアはメモリのみ。全 Signal が同時に再起動すると、ノードの次のハートビート（最大 20 秒）まで `Lookup` は空になる。

## 10. 既定値の一覧

| 項目 | 値 | 定義 |
|---|---|---|
| keep-alive / idle | 7 秒 / 25 秒 | `ProtocolConfig` |
| ハートビート | 20 秒 | `ProtocolConfig::heartbeat_interval` |
| レコード TTL | 60 秒 | `ProtocolConfig::record_ttl` |
| トゥームストーン保持 | TTL × 5 | `TOMBSTONE_TTL_FACTOR` |
| プローブ間隔 / 上限 | 150 ms / 7 秒 | `ProtocolConfig::probe_interval` / `probe_timeout` |
| Connect 有効期限 | 30 秒 | `ProtocolConfig::connect_ttl` |
| `seq` の跳躍上限 | 100000 | `ProtocolConfig::max_seq_jump` |
| レート制限 | 10 秒に 50 要求 | `RateLimitConfig` |
| 最大フレーム | 64 KiB（node ↔ Signal）/ 1 MiB（Signal 間） | `SignalConfig::max_frame` / `SyncConfig::max_frame` |
| 要求の受信猶予 | 10 秒 | `SignalConfig::request_timeout` |
| push キュー | 64 | `SignalConfig::push_queue` |
| 期限切れレコードの掃除 | 10 秒ごと | `SignalConfig::sweep_interval` |
| ダイジェスト間隔 | 15 秒 | `SyncConfig::digest_interval` |
| 同期の再ダイヤル | 100 ms → 5 秒（倍々） | `SyncConfig::reconnect_backoff` |
| 同期メッセージの件数 / キュー | 64 / 256 | `SyncConfig` |
| ノード側の要求タイムアウト | 5 秒 | `SignalSet` |

## 11. 実装していないもの

- Signal のメンバーシップと失効情報の Raft 連携（フェーズ2）、SAN URI の cluster / role 照合（フェーズ2）。
- 承認端末向けの口（HTTPS/WSS）（フェーズ3）。
- relay（`CandidateKind::Relay` の型だけがある）。
- レコードの永続化。
- Connect / Accept の配信保証。
