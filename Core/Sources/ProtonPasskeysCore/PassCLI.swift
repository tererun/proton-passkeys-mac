import Foundation

// MARK: - JSON モデル（pass-cli 2.7 の出力で確認済み）
//
// `pass-cli vault list --output json`
//   { "vaults": [ { "name", "vault_id", "share_id" } ] }
// `pass-cli item list --share-id <ID> --filter-type login --filter-state active --output json --show-secrets`
//   { "items": [ { "id", "share_id", "vault_id", "state", "content": { "title",
//       "content": { "Login": { ..., "passkeys": [ ... ] } } } } ] }

public struct PassVault: Decodable, Sendable, Equatable {
    public let name: String
    public let vaultID: String
    public let shareID: String

    enum CodingKeys: String, CodingKey {
        case name
        case vaultID = "vault_id"
        case shareID = "share_id"
    }
}

public struct PassCLIPasskey: Decodable, Sendable {
    public let keyID: String
    public var content: [UInt8]
    public let rpID: String?

    enum CodingKeys: String, CodingKey {
        case keyID = "key_id"
        case content
        case rpID = "rp_id"
    }
}

public struct PassLoginItem: Sendable {
    public let itemID: String
    public let shareID: String
    public let title: String
    public let state: String
    public var username: String = ""
    public var email: String = ""
    public var urls: [String] = []
    /// 秘密情報。表示・ログに出さないこと
    public var totpURI: String = ""
    /// カスタム欄の確認コード（name, otpauth URI）。URI は秘密情報
    public var customTOTPs: [CustomTOTP] = []
    /// すべてのカスタム欄の名前（値は持たない）
    public var extraFieldNames: [String] = []
    public var passkeys: [PassCLIPasskey]

    public struct CustomTOTP: Sendable, Equatable {
        public let name: String
        public let uri: String
        public init(name: String, uri: String) {
            self.name = name
            self.uri = uri
        }
    }

    public init(itemID: String, shareID: String, title: String, state: String,
                username: String = "", email: String = "", urls: [String] = [], totpURI: String = "",
                customTOTPs: [CustomTOTP] = [], extraFieldNames: [String] = [],
                passkeys: [PassCLIPasskey]) {
        self.itemID = itemID
        self.shareID = shareID
        self.title = title
        self.state = state
        self.username = username
        self.email = email
        self.urls = urls
        self.totpURI = totpURI
        self.customTOTPs = customTOTPs
        self.extraFieldNames = extraFieldNames
        self.passkeys = passkeys
    }
}

enum PassCLIJSON {
    struct VaultList: Decodable { let vaults: [PassVault] }

    struct ItemList: Decodable {
        let items: [Lossy<Item>]
    }

    /// `item view --output json` → `{ "item": {...} }`
    struct ItemView: Decodable {
        let item: Item
    }

    struct Item: Decodable {
        let id: String
        let shareID: String
        let state: String?
        let content: ItemContent?

        enum CodingKeys: String, CodingKey {
            case id, state, content
            case shareID = "share_id"
        }
    }

    struct ItemContent: Decodable {
        let title: String?
        let content: TypedContent?
        let extraFields: [Lossy<ExtraField>]?

        enum CodingKeys: String, CodingKey {
            case title, content
            case extraFields = "extra_fields"
        }
    }

    /// `{ "name": "...", "content": { "Totp": "otpauth://..." } }`。
    /// Text / Hidden の値はあえてデコードしない（名前と Totp だけ）。
    struct ExtraField: Decodable {
        let name: String
        let totp: String?

        enum CodingKeys: String, CodingKey { case name, content }
        enum ContentKeys: String, CodingKey { case totp = "Totp" }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            name = (try? c.decode(String.self, forKey: .name)) ?? ""
            let inner = try? c.nestedContainer(keyedBy: ContentKeys.self, forKey: .content)
            totp = (try? inner?.decodeIfPresent(String.self, forKey: .totp)) ?? nil
        }
    }

    /// `{ "Login": {...} }` のような外部タグ付き enum。Login 以外は無視する。
    struct TypedContent: Decodable {
        let login: Login?
        enum CodingKeys: String, CodingKey { case login = "Login" }
        init(from decoder: Decoder) throws {
            let c = try? decoder.container(keyedBy: CodingKeys.self)
            login = try? c?.decodeIfPresent(Login.self, forKey: .login)
        }
    }

    /// password など不要な秘密フィールドはあえてデコードしない
    struct Login: Decodable {
        let username: String?
        let email: String?
        let urls: [String]?
        let totpURI: String?
        let passkeys: [PassCLIPasskey]?

        enum CodingKeys: String, CodingKey {
            case username, email, urls, passkeys
            case totpURI = "totp_uri"
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            username = try? c.decodeIfPresent(String.self, forKey: .username)
            email = try? c.decodeIfPresent(String.self, forKey: .email)
            urls = try? c.decodeIfPresent([String].self, forKey: .urls)
            totpURI = try? c.decodeIfPresent(String.self, forKey: .totpURI)
            passkeys = try? c.decodeIfPresent([PassCLIPasskey].self, forKey: .passkeys)
        }
    }

    /// 1 件の形式違いで全体が失敗しないように
    struct Lossy<T: Decodable>: Decodable {
        let value: T?
        init(from decoder: Decoder) throws {
            value = try? T(from: decoder)
        }
    }
}

public enum PassCLIParser {
    public static func vaults(from data: Data) throws -> [PassVault] {
        do {
            return try JSONDecoder().decode(PassCLIJSON.VaultList.self, from: data).vaults
        } catch {
            throw PassCLIError.invalidOutput("vault list の JSON を解釈できません")
        }
    }

    /// Active な Login アイテムをすべて返す
    public static func loginItems(from data: Data) throws -> [PassLoginItem] {
        let list: PassCLIJSON.ItemList
        do {
            list = try JSONDecoder().decode(PassCLIJSON.ItemList.self, from: data)
        } catch {
            throw PassCLIError.invalidOutput("item list の JSON を解釈できません")
        }
        return list.items.compactMap { lossy -> PassLoginItem? in
            guard let item = lossy.value,
                  (item.state ?? "Active").caseInsensitiveCompare("Active") == .orderedSame,
                  let login = item.content?.content?.login else { return nil }
            return makeItem(item, login)
        }
    }

    /// パスキーを持つ Active な Login アイテムだけを返す
    public static func loginItemsWithPasskeys(from data: Data) throws -> [PassLoginItem] {
        try loginItems(from: data).filter { !$0.passkeys.isEmpty }
    }

    /// `item view --output json` の Login 部分
    public static func viewedLoginItem(from data: Data) throws -> PassLoginItem {
        guard let view = try? JSONDecoder().decode(PassCLIJSON.ItemView.self, from: data),
              let login = view.item.content?.content?.login else {
            throw PassCLIError.invalidOutput("item view の JSON を解釈できません")
        }
        return makeItem(view.item, login)
    }

    private static func makeItem(_ item: PassCLIJSON.Item, _ login: PassCLIJSON.Login) -> PassLoginItem {
        let extras = (item.content?.extraFields ?? []).compactMap(\.value)
        return PassLoginItem(itemID: item.id, shareID: item.shareID,
                             title: item.content?.title ?? "", state: item.state ?? "Active",
                             username: login.username ?? "", email: login.email ?? "",
                             urls: login.urls ?? [], totpURI: login.totpURI ?? "",
                             customTOTPs: extras.compactMap { f in
                                 guard let uri = f.totp, !uri.isEmpty else { return nil }
                                 return PassLoginItem.CustomTOTP(name: f.name, uri: uri)
                             },
                             extraFieldNames: extras.map(\.name),
                             passkeys: login.passkeys ?? [])
    }
}

// MARK: - エラー

public enum PassCLIError: Error, LocalizedError, Equatable {
    case notFound
    case notLoggedIn(String)
    case failed(status: Int32, message: String)
    case timedOut
    case invalidOutput(String)

    public var errorDescription: String? {
        switch self {
        case .notFound:
            "pass-cli が見つかりません。設定でパスを指定してください。"
        case .notLoggedIn(let msg):
            "pass-cli がログインしていないか、セッションが切れています。ターミナルで `pass-cli login` を実行してください。\n\(msg)"
        case .failed(let status, let msg):
            "pass-cli がエラー終了しました (exit \(status))。\n\(msg)"
        case .timedOut:
            "pass-cli がタイムアウトしました。"
        case .invalidOutput(let msg):
            "pass-cli の出力を解釈できません: \(msg)"
        }
    }

    /// stderr の文言からログイン切れを推定する
    static func classify(status: Int32, stderr: String) -> PassCLIError {
        let lower = stderr.lowercased()
        let loginHints = ["not logged", "login", "log in", "session", "unauthorized", "unauthenticated",
                          "401", "expired", "authenticate"]
        let trimmed = String(stderr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(500))
        if loginHints.contains(where: lower.contains) {
            return .notLoggedIn(trimmed)
        }
        return .failed(status: status, message: trimmed)
    }
}

// MARK: - 実行

public protocol PassCLIProviding: Sendable {
    func listVaults() async throws -> [PassVault]
    /// Active な Login アイテムをすべて返す
    func listLoginItems(shareID: String) async throws -> [PassLoginItem]
}

public struct PassCLIClient: PassCLIProviding {
    public let executableURL: URL
    public var timeout: TimeInterval

    public init(executableURL: URL, timeout: TimeInterval = 180) {
        self.executableURL = executableURL
        self.timeout = timeout
    }

    /// 設定値 → よくあるインストール先 → ログインシェルの `command -v` の順で解決
    public static func resolveExecutable(configuredPath: String?) -> URL? {
        let fm = FileManager.default
        if let p = configuredPath?.trimmingCharacters(in: .whitespaces), !p.isEmpty {
            let expanded = (p as NSString).expandingTildeInPath
            return fm.isExecutableFile(atPath: expanded) ? URL(fileURLWithPath: expanded) : nil
        }
        let home = fm.homeDirectoryForCurrentUser.path
        let candidates = [
            "\(home)/.local/bin/pass-cli",
            "/opt/homebrew/bin/pass-cli",
            "/usr/local/bin/pass-cli",
            "\(home)/bin/pass-cli",
        ]
        if let hit = candidates.first(where: fm.isExecutableFile(atPath:)) {
            return URL(fileURLWithPath: hit)
        }
        // GUI アプリの PATH は最小限なので、ログインシェル経由で探す
        let shell = ProcessInfo.processInfo.environment["SHELL"] ?? "/bin/zsh"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: shell)
        p.arguments = ["-lc", "command -v pass-cli"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        p.standardInput = FileHandle.nullDevice
        do {
            try p.run()
            let data = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            let path = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            if p.terminationStatus == 0, !path.isEmpty, fm.isExecutableFile(atPath: path) {
                return URL(fileURLWithPath: path)
            }
        } catch {}
        return nil
    }

    public func listVaults() async throws -> [PassVault] {
        let out = try await run(["vault", "list", "--output", "json"])
        return try PassCLIParser.vaults(from: out)
    }

    public func listLoginItems(shareID: String) async throws -> [PassLoginItem] {
        // stdout はメモリ上でのみ扱い、ファイルには書かない
        var out = try await run([
            "item", "list",
            "--share-id", shareID,
            "--filter-type", "login",
            "--filter-state", "active",
            "--output", "json",
            "--show-secrets",
        ])
        defer { out.wipe() }
        return try PassCLIParser.loginItems(from: out)
    }

    // MARK: 書き込み（確認コードの設定用）

    /// 新しい Login アイテムを作る。秘密値（totp_uri）は引数ではなく stdin のテンプレートで渡す。
    public func createLogin(shareID: String, title: String, username: String, urls: [String], totpURI: String) async throws {
        let template: [String: Any] = [
            "title": title,
            "username": username.isEmpty ? NSNull() : username,
            "email": NSNull(),
            "password": NSNull(),
            "totp_uri": totpURI,
            "urls": urls,
            "extra_fields": [Any](),
        ]
        var json = try JSONSerialization.data(withJSONObject: template)
        defer { json.wipe() }
        var out = try await run(["item", "create", "login", "--share-id", shareID, "--from-template", "-"], stdin: json)
        out.wipe()
    }

    /// 既存の Login アイテムに、確認コードを「カスタムの TOTP 欄」として追加する。
    ///
    /// pass-cli の `item update` は標準の TOTP 欄（totp_uri）を変更できない（公式ドキュメント・実機で確認）。
    /// `--field-type totp` で新しい欄を作り、`item view` で反映を確認する。
    /// 既存の欄と名前が重ならないように、必要なら "名前 2" のように番号を付ける。
    ///
    /// 注意: `item update` は stdin を受け付けないため、URI がコマンドライン引数になる
    /// （同じユーザーのプロセスからは実行中に `ps` で見える）。
    /// - Returns: 実際に使った欄の名前
    @discardableResult
    public func addTOTPField(shareID: String, itemID: String, preferredName: String, totpURI: String) async throws -> String {
        let before = try await viewLogin(shareID: shareID, itemID: itemID)
        let name = Self.uniqueFieldName(preferredName, existing: before.extraFieldNames)
        var out = try await run(["item", "update", "--share-id", shareID, "--item-id", itemID,
                                 "--field", "\(name)=\(totpURI)", "--field-type", "totp"])
        out.wipe()
        let after = try await viewLogin(shareID: shareID, itemID: itemID)
        let key = name.precomposedStringWithCanonicalMapping
        guard after.customTOTPs.contains(where: {
            $0.name.precomposedStringWithCanonicalMapping == key && $0.uri == totpURI
        }) else {
            throw PassCLIError.invalidOutput("確認コード欄の追加を確認できませんでした。Proton Pass でアイテムを確認してください。")
        }
        return name
    }

    static func uniqueFieldName(_ preferred: String, existing: [String]) -> String {
        let base = preferred.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "=", with: "-")
        let root = base.isEmpty ? "確認コード" : base
        let taken = Set(existing.map { $0.precomposedStringWithCanonicalMapping })
        var candidate = root
        var n = 2
        while taken.contains(candidate.precomposedStringWithCanonicalMapping) {
            candidate = "\(root) \(n)"
            n += 1
        }
        return candidate
    }

    public func viewLogin(shareID: String, itemID: String) async throws -> PassLoginItem {
        var out = try await run(["item", "view", "--share-id", shareID, "--item-id", itemID, "--output", "json"])
        defer { out.wipe() }
        return try PassCLIParser.viewedLoginItem(from: out)
    }

    /// stdout を返す。非ゼロ終了はエラー。
    public func run(_ arguments: [String], stdin input: Data? = nil) async throws -> Data {
        let process = Process()
        process.executableURL = executableURL
        process.arguments = arguments
        var env = ProcessInfo.processInfo.environment
        env["NO_COLOR"] = "1"
        let dir = executableURL.deletingLastPathComponent().path
        env["PATH"] = ([dir, "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"] + [env["PATH"] ?? ""])
            .filter { !$0.isEmpty }.joined(separator: ":")
        process.environment = env

        let stdout = Pipe()
        let stderr = Pipe()
        let stdinPipe = input.map { _ in Pipe() }
        process.standardOutput = stdout
        process.standardError = stderr
        process.standardInput = stdinPipe ?? FileHandle.nullDevice
        let inputBox = DataBox()
        inputBox.data = input ?? Data()

        let box = ProcessBox(process)
        let timeout = self.timeout

        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    try box.process.run()
                } catch {
                    cont.resume(throwing: PassCLIError.notFound)
                    return
                }
                if let stdinPipe {
                    DispatchQueue.global().async {
                        let h = stdinPipe.fileHandleForWriting
                        try? h.write(contentsOf: inputBox.data)
                        try? h.close()
                        inputBox.data.wipe()
                    }
                }
                let timer = DispatchWorkItem { [box] in
                    if box.process.isRunning {
                        box.timedOut = true
                        box.process.terminate()
                    }
                }
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)

                // パイプ詰まりを避けるため stdout/stderr を並行で読み切る
                let group = DispatchGroup()
                let errBox = DataBox()
                group.enter()
                DispatchQueue.global().async {
                    errBox.data = stderr.fileHandleForReading.readDataToEndOfFile()
                    group.leave()
                }
                let outData = stdout.fileHandleForReading.readDataToEndOfFile()
                group.wait()
                box.process.waitUntilExit()
                timer.cancel()

                if box.timedOut {
                    cont.resume(throwing: PassCLIError.timedOut)
                    return
                }
                let status = box.process.terminationStatus
                guard status == 0 else {
                    var o = outData
                    o.wipe()
                    let msg = String(decoding: errBox.data, as: UTF8.self)
                    cont.resume(throwing: PassCLIError.classify(status: status, stderr: msg))
                    return
                }
                cont.resume(returning: outData)
            }
        }
    }
}

private final class ProcessBox: @unchecked Sendable {
    let process: Process
    var timedOut = false
    init(_ p: Process) { process = p }
}

private final class DataBox: @unchecked Sendable {
    var data = Data()
}
