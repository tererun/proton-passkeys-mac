# Proton Passkeys for macOS

Proton Pass に保存されたパスキーを、macOS 標準のパスキー UI（Safari・ネイティブアプリ・システムの WebAuthn ダイアログ）から使うための、非公式の Credential Provider です。仕様は [SPEC.md](SPEC.md) を参照してください。

- 対応するのは **既存パスキーでのログイン（assertion）だけ**です。新しいパスキーは Proton Pass のブラウザ拡張で作成してください
- データの取得には公式 CLI `pass-cli` を使います。Proton Pass 公式アプリには手を加えません

## 構成

| パス | 内容 |
|---|---|
| `Core/` | Swift Package `ProtonPasskeysCore`（MessagePack デコーダ、パスキーのデコードと検証、assertion 生成、Keychain、pass-cli、同期）とユニットテスト |
| `Core/Sources/ppk-check` | ドライラン CLI。pass-cli から読んでデコード・検証・署名テストまで行い、Keychain には書き込みません |
| `App/ProtonPasskeys` | 親アプリ（メニューバー常駐、非サンドボックス） |
| `Extension/CredentialProvider` | AutoFill Credential Provider Extension（サンドボックス） |
| `Config/Shared.xcconfig` | Team ID / Bundle ID / Keychain access group を **ここ 1 か所**で設定 |
| `project.yml` | XcodeGen のプロジェクト定義 |
| `tools/gen_fixture.py` | テスト用フィクスチャの生成（テスト専用の鍵を使用） |

## インストール（配布版）

1. [Releases](https://github.com/tererun/proton-passkeys-mac/releases) から `ProtonPasskeys-<version>.zip` をダウンロードして展開し、`ProtonPasskeys.app` を `/Applications` に移します（Developer ID で署名し、公証済みです）
2. `pass-cli` を入れて、`pass-cli login` でログインしておきます（Proton Pass の有料プランが必要です）
3. アプリを起動し、下の「有効化」の手順に進みます

配布版を使うだけなら、Xcode と Apple Developer Program は不要です。対応は macOS 14 以降で、確認コードは macOS 15 以降です。

## ソースからビルドする場合に必要なもの

- macOS 14 以降、Xcode 16 以降
- Apple Developer Program（有料）。AutoFill Credential Provider の entitlement と Keychain Sharing に必要です
- `pass-cli`（Proton Pass の有料プラン）。事前に `pass-cli login` でログインしておきます
- [XcodeGen](https://github.com/yonaskolb/XcodeGen)（`brew install xcodegen`）

## ビルド

1. `Config/Shared.xcconfig` の `PP_TEAM_ID` と `PP_BUNDLE_ID` を自分の値に書き換えます
2. プロジェクトを生成して開きます

   ```bash
   xcodegen generate
   ```

   ```bash
   open ProtonPasskeys.xcodeproj
   ```

3. スキーム `ProtonPasskeys` を実行します。拡張はアプリの `Contents/PlugIns` に組み込まれます

## 有効化

1. ProtonPasskeys.app を起動します（メニューバーに鍵アイコンが表示されます）
2. **システム設定 → 一般 → 自動入力とパスワード** を開き、「Proton Passkeys」をオンにします
3. メニューの「今すぐ同期」を押します。拡張がオフのままだと、Identity の登録はスキップされ、メニューに警告が表示されます

拡張が設定に表示されない場合は、アプリを `/Applications` に置いて一度起動してください。それでも出なければ `pluginkit -m -p com.apple.authentication-services-credential-provider-ui` で登録状態を確認できます。

## 使い方

- Safari などでパスキーのログインを始めると、システムのダイアログに Proton Passkeys が候補として表示されます。選ぶと Touch ID（またはパスワード）で認証してから署名します
- 同期は、起動時・メニューからの手動実行・一定間隔（既定 30 分）で行われます
- **flags**: 既定は `0x1D`（UP|UV|BE|BS、同期型パスキー）です。BE の違いでログインを拒否する RP がある場合は、設定の「flags」タブで `0x05` に切り替えてください（RP ごとに上書きできます）

## 確認コード（TOTP）

macOS 15 以降では、確認コードにも対応します。

- **自動入力**：同期のときに Proton Pass の `totp_uri` も共有 Keychain（Touch ID 必須）に取り込みます。サイトで確認コードの入力欄にフォーカスすると、候補に Proton Passkeys が表示されます。候補は Login アイテムの URL のドメインで絞り込みます。不要なら、設定の「一般 → 確認コード」でオフにできます
- **設定先アプリ**：「システム設定 → 一般 → 自動入力とパスワード → 確認コードを設定するアプリ」で Proton Passkeys を選びます（メニューの「設定先アプリにする…」からも開けます）。こうすると、QR コードや `otpauth://` リンクを開いたときに設定ウィンドウが出ます。既存の Login アイテムに追加するか、新しいアイテムを作って、Proton Pass に保存します
  - 新規作成では `pass-cli item create login --from-template -` を使い、確認コードは stdin で渡します。標準の確認コード欄に入ります
  - 既存アイテムに追加する場合、pass-cli は標準の確認コード欄を変更できません（[公式ドキュメント](https://protonpass.github.io/pass-cli/commands/item/)と実機で確認済み）。そのため `item update --field "名前=otpauth://…" --field-type totp` で **カスタムの確認コード欄** を追加し、保存後に `item view` で反映を確認します。既存の確認コードは上書きしません。同期では、標準欄とカスタム欄の両方を取り込みます
  - `item update` は stdin を受け付けません。そのため実行中の数秒間は、URI がコマンドライン引数として同じユーザーのプロセスから見える点に注意してください

## テスト

```bash
cd Core && swift test
```

Xcode を入れず Command Line Tools だけの環境では、Swift Testing のマクロプラグインのパスを明示する必要があります。

```bash
cd Core && swift test -Xswiftc -plugin-path -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing
```

実データでのドライラン（秘密値は出力しません）:

```bash
cd Core && swift run ppk-check
```

フィクスチャを作り直すには次を実行します（`pip install msgpack cryptography` が必要）。

```bash
python3 tools/gen_fixture.py
```

## リリース（メンテナ向け）

`Config/Shared.xcconfig` の `MARKETING_VERSION` を上げてから実行します。Xcode にサインインしたアカウントで Developer ID 署名と公証を行い、`build/release/` に zip を作ります。`--publish` を付けると、GitHub Release も作成します。

```bash
tools/release.sh --publish
```

## セキュリティ

- 秘密鍵 d は共有 Keychain（Data Protection Keychain）に保存します。設定は `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` と `.userPresence`、iCloud 同期なしです
- 拡張は署名の前に必ず `LAContext.evaluatePolicy(.deviceOwnerAuthentication)` を通します。認証済みの context で Keychain を読むので、プロンプトは 1 回で済みます
- 非秘密のメタデータ（rp、ユーザー名、credential ID、user handle）は `kSecAttrGeneric` に保存しています。一覧表示は認証なしで行えます
- ログに出すのは rp_id と credential ID のハッシュ（SHA-256 の先頭 8 バイト）だけです。ユーザー名は `.private` 指定で記録します
- pass-cli の stdout はメモリ上でだけ扱います。使い終わったバッファは可能な範囲でゼロクリアします
