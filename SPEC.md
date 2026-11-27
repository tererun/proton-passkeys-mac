# Proton Pass Passkey Provider for macOS — 仕様書

## 1. 目的

Proton Pass に保存されたパスキーを、macOS のシステム標準パスキー UI（Safari・ネイティブアプリ・システムの WebAuthn ダイアログ）から使えるようにする。

公式の Proton Pass macOS アプリ（Electron）には `ASCredentialProviderExtension` が無いため、「システム設定 → 一般 → 自動入力とパスワード」に Proton Pass が出てこない。これを補う **独立した自作アプリ＋ Credential Provider Extension** を作る。Proton Pass 公式アプリのバンドルには一切手を入れない。

データ取得には公式 CLI `pass-cli` を使う。

### スコープ

- **対象（v1）**: 既存パスキーでの **ログイン（assertion）**
- **対象外（v1）**: 新規パスキーの登録（registration）。`pass-cli` の `item create` / `item update` にパスキー項目が無く、Proton への書き戻し手段がないため。新規作成は Proton Pass のブラウザ拡張（Chrome / Firefox）で行う運用とする
- **対象外**: パスワードの自動入力（将来拡張の余地として設計上は妨げない）

## 2. 前提・環境

- macOS 14 以降（`ASPasskeyCredentialRequest` / `ASPasskeyAssertionCredential` が使えること）。開発機は macOS 26 (Tahoe)
- Swift / SwiftUI、Xcode
- Apple Developer Program（有料）アカウント。`com.apple.developer.authentication-services.autofill-credential-provider` entitlement と Keychain Sharing に必要
- `pass-cli` がインストール済みでログイン済み（`pass-cli login`）。CLI は Proton Pass の有料プラン（Plus / Family / Professional / bundle）でのみ利用可能
- `pass-cli` のパスはハードコードせず、設定で変更可能にする（既定は `which pass-cli` 相当で解決）

## 3. 検証済みのデータ形式（重要）

以下は実データで検証済み。

### 3.1 CLI 出力

```
pass-cli item view --output json "pass://<VaultName>/<ItemTitle>"
pass-cli item view --output json --vault-name <V> --item-title <T>
pass-cli item list --vault-name <V>          # 一覧
```

パスキーは JSON の次のパスにある:

```
item.content.content.Login.passkeys[]
```

各要素:

```ts
{
  key_id: string,
  content: number[],        // シリアライズ済みパスキー本体（バイト列が整数配列で入っている）
  create_time: number,
  note: string,
  credential_id: number[],
  user_handle: number[],
  creation_data: { os_name, os_version, device_name, app_version: string }
}
```

全アイテム走査の方法（vault 一覧 → item 一覧 → 各 Login アイテムの view）は Claude Code 側で `pass-cli --help` / 公式ドキュメント https://protonpass.github.io/pass-cli/ を確認して実装すること。出力形式を推測で決め打ちしないこと。

### 3.2 `content` の形式：MessagePack の二重構造

`content` を `[UInt8]` → `Data` にしたものは **MessagePack**。

**外側**:

```
{ "c": <bin を整数配列で表したもの, 例: 540要素>, "v": 1 }
```

- `v` はフォーマットバージョン。**`v == 1` 以外は未対応としてスキップしログに出す**
- `c` は「バイト列を msgpack array of uint で表現したもの」（rmp-serde の `Vec<u8>` 既定シリアライズ）。要素は fixint または `0xcc` uint8 で来る

**内側**（`c` をバイト列に戻して再度 msgpack デコード）: 8 エントリの map

| キー | 型 | 内容 |
|---|---|---|
| `key` | map | COSE 鍵（coset の `CoseKey` を serde で直列化したもの。下記） |
| `cid` | bytes-as-array (16) | credential ID |
| `rid` | str | RP ID（例: `login.microsoft.com`） |
| `uhd` | bytes-as-array | user handle |
| `cnt` | nil または int | 署名カウンタ。検証データでは nil |
| `ext` | map | 拡張。`{ "hmac_secret": nil }` |
| `udn` | str | user display name |
| `un` | str | user name |

**`key`（CoseKey）**:

```
{
  "kty":  { "t": <str>, "c": "EC2" },
  "kid":  [],
  "alg":  { "t": <str>, "c": "ES256" },
  "kops": [],
  "biv":  [],
  "par":  [ [label, value], ... ]   // 4 要素
}
```

- `label` = `{ "t": "Int"系, "c": <int> }`
- `value` = `{ "t": <型名>, "c": <中身> }`
  - Integer の場合 `c` は `{ "inner": <16バイト整数配列> }`（i128 を直列化したもの。バイトオーダーは要確認、値は 1 = P-256 のはず）
  - Bytes の場合 `c` は 32 要素の整数配列

`par` のラベル（検証済み）:

| label | 意味 | value |
|---|---|---|
| -1 | crv | Integer（P-256） |
| -2 | x | Bytes 32 |
| -3 | y | Bytes 32 |
| -4 | **d（秘密鍵）** | Bytes 32 |

`t` の具体的な文字列値はデコード時に実データで確認すること（長さのみ確認済み: kty/alg の `t` は 6 文字、label の `t` は 3 文字、Bytes の `t` は 5 文字）。判定は `t` の文字列ではなく `c` の型で行うほうが堅牢。

**検証済み事項**: `d` から導出した公開鍵が `x`・`y` と一致することを確認済み（Python `cryptography` で検証）。

### 3.3 参照用 Python（検証に使ったもの）

```python
import json, sys, msgpack
from cryptography.hazmat.primitives.asymmetric import ec

def unpack(b): return msgpack.unpackb(b, raw=False, strict_map_key=False)

d = json.load(sys.stdin)
for pk in d["item"]["content"]["content"]["Login"]["passkeys"]:
    outer = unpack(bytes(pk["content"]))
    inner = unpack(bytes(outer["c"]))
    key = inner["key"]
    params = {lab["c"]: val for lab, val in key["par"]}
    x, y, dd = (bytes(params[i]["c"]) for i in (-2, -3, -4))
    pub = ec.derive_private_key(int.from_bytes(dd, "big"), ec.SECP256R1()).public_key().public_numbers()
    assert pub.x.to_bytes(32, "big") == x and pub.y.to_bytes(32, "big") == y
```

Swift 実装でも同じ検証（d → 公開鍵 → x,y 一致）を同期時に必ず行い、不一致のパスキーは取り込まない。

## 4. アーキテクチャ

```
┌──────────────────────────────┐
│ ProtonPasskeys.app（親アプリ）│  非サンドボックス
│  - pass-cli を Process で実行 │
│  - msgpack デコード・検証     │
│  - 共有 Keychain へ保存       │
│  - ASCredentialIdentityStore  │
│    へ identity 登録           │
│  - メニューバー常駐 + 手動同期│
└──────────────┬───────────────┘
               │ 共有 Keychain（同一 access group）
┌──────────────▼───────────────┐
│ CredentialProvider.appex      │  サンドボックス必須
│  - Keychain から鍵を読む      │
│  - Touch ID（LAContext）      │
│  - assertion 生成・署名       │
└──────────────────────────────┘
```

- 拡張は App Extension のためサンドボックス必須。**拡張から pass-cli を直接呼ばない**
- 親アプリと拡張は Keychain Sharing の同一アクセスグループでデータを共有する

### 4.1 ターゲット構成

1. **ProtonPasskeys**（macOS App, SwiftUI, メニューバー常駐 `MenuBarExtra`）
   - App Sandbox: OFF（pass-cli 実行のため）
   - Capabilities: AutoFill Credential Provider, Keychain Sharing
2. **CredentialProvider**（AutoFill Credential Provider Extension）
   - Capabilities: AutoFill Credential Provider, Keychain Sharing（同一グループ）
   - Info.plist: `NSExtension > NSExtensionAttributes > ASCredentialProviderExtensionCapabilities > ProvidesPasskeys = YES`
3. **ProtonPasskeysCore**（Swift Package or framework、両ターゲットから利用）
   - MessagePack デコーダ、モデル、Keychain アクセス、assertion 生成
   - ユニットテスト対象

Bundle ID / Team ID / Keychain access group は設定値として 1 か所にまとめ、後から差し替えやすくする。

## 5. 機能仕様

### 5.1 同期（親アプリ）

1. `pass-cli` で全 vault の Login アイテムを走査し、`passkeys` を持つものを集める
2. 各パスキーをデコード（§3.2）、`v == 1` と `kty == EC2` と `alg == ES256` を確認。それ以外はスキップしてログ
3. d → 公開鍵を導出して x,y と照合。不一致はスキップ
4. 共有 Keychain に保存（§6）。キーは `credential_id` の base64url
5. Proton 側から消えたパスキーは Keychain からも削除（差分同期）
6. `ASCredentialIdentityStore.shared.replaceCredentialIdentities(_:)` で `ASPasskeyCredentialIdentity(relyingPartyIdentifier: rid, userName: un, credentialID: cid, userHandle: uhd, recordIdentifier: key_id)` を登録
7. 同期タイミング: 起動時・メニューからの手動実行・一定間隔（既定 30 分、設定可）
8. pass-cli が未ログイン / セッション切れの場合はエラーを UI に出し、`pass-cli login` を促す（アプリが認証情報を扱わない）

依存の外部ライブラリは最小限に。MessagePack は **必要な型だけの自前デコーダ** を推奨（fixmap/map16/map32、fixstr/str8/16/32、bin8/16/32、fixarray/array16/32、positive/negative fixint、uint8〜64、int8〜64、nil、bool）。未知の型は明示的にエラー。

### 5.2 Assertion（拡張）

実装するメソッド（macOS 14+ の `ASCredentialRequest` 系 API）:

- `prepareCredentialList(for:requestParameters:)` — 一覧から選ばせる UI（passkey の場合）
- `provideCredentialWithoutUserInteraction(for:)` — UV が必要なので原則 `ASExtensionError.userInteractionRequired` を返して UI 経由にする
- `prepareInterfaceToProvideCredential(for:)` — Touch ID を通して署名

署名処理:

```swift
func makeAssertion(rpId: String, credentialID: Data, userHandle: Data,
                   d: Data, clientDataHash: Data, flags: UInt8) throws -> ASPasskeyAssertionCredential {
    var authData = Data(SHA256.hash(data: Data(rpId.utf8)))  // rpIdHash (32)
    authData.append(flags)                                     // flags (1)
    authData.append(contentsOf: [0, 0, 0, 0])                  // signCount (4) = 0
    let key = try P256.Signing.PrivateKey(rawRepresentation: d)
    let sig = try key.signature(for: authData + clientDataHash) // CryptoKit が SHA-256 を取る
    return ASPasskeyAssertionCredential(
        userHandle: userHandle, relyingParty: rpId,
        signature: sig.derRepresentation,                       // DER
        clientDataHash: clientDataHash,
        authenticatorData: authData, credentialID: credentialID)
}
```

完了は `extensionContext.completeAssertionRequest(using:)`。

**flags**:

- 既定 `0x1D` = UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10)（同期型パスキーとして）
- RP は登録時から BE が変化すると拒否し得る。Proton が登録時に BE を立てたかは保存データから分からないため、**flags を設定で切り替え可能**にする（`0x1D` / `0x05`）。RP 単位の上書き設定があるとなお良い
- signCount: `cnt` が nil なら 0。数値の場合でもローカルでは増やさない（Proton と同期できないため）。0 を返し続ける

**UV**: 署名前に必ず `LAContext.evaluatePolicy(.deviceOwnerAuthentication…)` を通す。失敗時は `ASExtensionError.userCanceled` 等で終了。

## 6. セキュリティ要件

- 秘密鍵 d は共有 Keychain に `kSecClassGenericPassword` で保存
  - `kSecAttrAccessible = kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
  - `SecAccessControl` に `.userPresence`（または `.biometryCurrentSet`）を付ける
  - iCloud Keychain 同期させない（`kSecAttrSynchronizable = false`）
- d・x・y・user handle をログやエラーメッセージに出さない。ログに出してよいのは rp_id、user name、credential_id のハッシュ程度
- pass-cli の stdout はメモリ上でのみ扱い、ファイルに書かない
- 同期で使い終わったバイト列は可能な範囲でゼロクリア
- 公式 Proton Pass アプリのバンドルや設定には触れない

## 7. テスト

- **ユニットテスト（Core）**
  - MessagePack デコーダ：各型、ネスト、bytes-as-array → Data 変換
  - パスキーデコード：§3.2 の構造を再現したフィクスチャ（**テスト用に生成した鍵で作る。実データの鍵をリポジトリに入れない**）
  - d → x,y 検証の成功/失敗
  - authenticatorData の組み立て（長さ 37、rpIdHash、flags、counter）
  - 署名を公開鍵で検証できること（CryptoKit の `isValidSignature`）
- **結合テスト**
  - webauthn.io などのテストサイトで、Proton Pass ブラウザ拡張で作ったパスキーを Safari から自作プロバイダで使ってログインできること
  - その後 login.microsoft.com で実運用確認（flags の挙動を確認）
- **フィクスチャ生成スクリプト**: Python（msgpack + cryptography）で §3.2 と同形式のテストデータを作るスクリプトを `tools/` に置く

## 8. マイルストーン

1. Core: MessagePack デコーダ + パスキーデコード + 検証 + ユニットテスト
2. 親アプリ: pass-cli 呼び出し、同期、Keychain 保存、Identity 登録、メニューバー UI
3. 拡張: 一覧 UI、Touch ID、assertion 生成
4. 結合テスト（webauthn.io → Microsoft）
5. 仕上げ: 設定画面（pass-cli パス、同期間隔、flags）、ログ、README（ビルド手順・有効化手順「システム設定 → 一般 → 自動入力とパスワード」）

## 9. 未確定事項（実装中に確認）

- ~~`pass-cli` で全アイテムを効率よく列挙する方法~~ → **確認済み（pass-cli 2.7.1）**: `vault list --output json` → `{"vaults":[{name, vault_id, share_id}]}`。各 vault で `item list --share-id <ID> --filter-type login --filter-state active --output json --show-secrets` を実行すると、`{"items":[{id, share_id, vault_id, state, content:{title, content:{Login:{…, passkeys:[…]}}}}]}` の形で全内容を一括取得でき、item ごとの `view` は不要。`state` には `Active` / `Trashed` がある。passkeys の要素には §3.1 の項目に加えて `domain` / `rp_id` / `rp_name` / `user_name` / `user_display_name` / `user_id` もある
- ~~CoseKey の `t` フィールドの実際の文字列値、Integer `inner` のバイトオーダー~~ → **確認済み**: kty/alg の `t` は `"assign"`、label と Integer の `t` は `"int"`、Bytes の `t` は `"bytes"`。Integer の `inner` は i128 の**リトルエンディアン**（`[1,0,…,0]` = 1）
- Proton が登録時に立てた BE/BS フラグ（実サイトでの成否で判断）
- `ext.hmac_secret` が非 nil のパスキーの扱い（v1 では PRF/hmac-secret 拡張は非対応で無視）
- 外側 `v` が将来変わった場合の扱い（v1 はスキップのみ）

## 10. 参考

- Proton Pass CLI: https://protonpass.github.io/pass-cli/ / https://github.com/protonpass/pass-cli
- Apple: AuthenticationServices — `ASCredentialProviderViewController`, `ASPasskeyCredentialRequest`, `ASPasskeyAssertionCredential`, `ASCredentialIdentityStore`
- 先行例: Bitwarden デスクトップ（Electron）の macOS パスキープロバイダ（`autofill_provider`）
- WebAuthn Level 3（authenticatorData / flags / BE・BS の扱い）
