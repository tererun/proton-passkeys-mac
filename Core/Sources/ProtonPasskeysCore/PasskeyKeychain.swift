import Foundation
import LocalAuthentication
import Security

public struct KeychainError: Error, CustomStringConvertible, Equatable {
    public let status: OSStatus
    public let operation: String

    public var description: String {
        let msg = SecCopyErrorMessageString(status, nil) as String? ?? "unknown"
        return "Keychain \(operation) 失敗 (\(status)): \(msg)"
    }

    public var isUserCanceled: Bool { status == errSecUserCanceled }
}

/// 共有 Keychain（Data Protection Keychain + access group）上の「秘密項目＋メタデータ項目」の組。
///
/// 1 件につき 2 項目を持つ（account は共通）:
/// - 秘密項目（`secretService`）: 秘密値を `kSecValueData` に保存し、`.userPresence` のアクセス制御を付ける
/// - メタデータ項目（`metadataService`）: 非秘密のメタデータを `kSecAttrGeneric` に JSON で保存。
///   アクセス制御なし・`AfterFirstUnlockThisDeviceOnly` なので、認証なし／画面ロック中でも一覧できる
///
/// アクセス制御付き項目は属性の列挙でも `errSecInteractionNotAllowed`(-25308) になり得るため、
/// 一覧は必ずメタデータ項目から作る。
struct SecretKeychain<Metadata: Codable>: Sendable {
    let accessGroup: String
    let secretService: String
    let metadataService: String
    let labelPrefix: String

    private func query(service: String, account: String? = nil) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
        if !accessGroup.isEmpty { q[kSecAttrAccessGroup as String] = accessGroup }
        if let account { q[kSecAttrAccount as String] = account }
        return q
    }

    func allMetadata() throws -> [Metadata] {
        var q = query(service: metadataService)
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        q[kSecReturnAttributes as String] = true

        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess else { throw KeychainError(status: status, operation: "list") }
        guard let items = result as? [[String: Any]] else { return [] }

        let decoder = JSONDecoder()
        return items.compactMap { attrs in
            guard let generic = attrs[kSecAttrGeneric as String] as? Data,
                  let meta = try? decoder.decode(Metadata.self, from: generic) else {
                Log.keychain.error("メタデータを読めない項目をスキップ")
                return nil
            }
            return meta
        }
    }

    func save(account: String, label: String, metadata: Metadata, secret: Data) throws {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &error
        ) else {
            throw KeychainError(status: errSecParam, operation: "access control")
        }

        // 既存分（旧形式の項目を含む）を消してから入れ直す
        try delete(account: account)

        var s = query(service: secretService, account: account)
        s[kSecAttrLabel as String] = "\(labelPrefix): \(label)"
        s[kSecAttrAccessControl as String] = access
        s[kSecValueData as String] = secret
        let secretStatus = SecItemAdd(s as CFDictionary, nil)
        guard secretStatus == errSecSuccess else { throw KeychainError(status: secretStatus, operation: "add") }

        var m = query(service: metadataService, account: account)
        m[kSecAttrLabel as String] = "\(labelPrefix) (metadata): \(label)"
        m[kSecAttrGeneric as String] = try JSONEncoder().encode(metadata)
        m[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        m[kSecValueData as String] = Data()
        let metaStatus = SecItemAdd(m as CFDictionary, nil)
        guard metaStatus == errSecSuccess else {
            // 片方だけ残さない
            _ = SecItemDelete(query(service: secretService, account: account) as CFDictionary)
            throw KeychainError(status: metaStatus, operation: "add metadata")
        }
    }

    func delete(account: String) throws {
        for q in [query(service: secretService, account: account), query(service: metadataService, account: account)] {
            let status = SecItemDelete(q as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw KeychainError(status: status, operation: "delete")
            }
        }
    }

    /// 秘密値を読む。`context` は `evaluatePolicy(.deviceOwnerAuthentication…)` 済みのものを渡す
    /// （同じ context を使うことで Keychain 側で再度プロンプトが出ない）。
    func secret(account: String, context: LAContext) throws -> Data {
        var q = query(service: secretService, account: account)
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        q[kSecReturnData as String] = true
        q[kSecUseAuthenticationContext as String] = context

        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            throw KeychainError(status: status, operation: "read")
        }
        return data
    }
}

// MARK: - パスキー

public protocol PasskeyStoring: Sendable {
    func allMetadata() throws -> [PasskeyMetadata]
    func save(_ metadata: PasskeyMetadata, privateKey: Data) throws
    func delete(credentialID: Data) throws
}

/// パスキー（秘密鍵 d）の保存先。account は credential ID の base64url。
public struct PasskeyKeychain: PasskeyStoring {
    public let config: AppConfig
    private let store: SecretKeychain<PasskeyMetadata>

    public init(config: AppConfig) {
        self.config = config
        store = SecretKeychain(accessGroup: config.keychainAccessGroup,
                               secretService: AppConfig.passkeyService,
                               metadataService: AppConfig.metadataService,
                               labelPrefix: "Proton Passkey")
    }

    public func allMetadata() throws -> [PasskeyMetadata] { try store.allMetadata() }

    public func save(_ metadata: PasskeyMetadata, privateKey: Data) throws {
        try store.save(account: metadata.keychainAccount, label: metadata.rpID, metadata: metadata, secret: privateKey)
    }

    public func delete(credentialID: Data) throws {
        try store.delete(account: credentialID.base64URLEncodedString)
    }

    public func privateKey(credentialID: Data, context: LAContext) throws -> Data {
        try store.secret(account: credentialID.base64URLEncodedString, context: context)
    }
}

// MARK: - 確認コード（TOTP）

public protocol OTPStoring: Sendable {
    func allMetadata() throws -> [OTPMetadata]
    func save(_ metadata: OTPMetadata, uri: Data) throws
    func delete(recordIdentifier: String) throws
}

/// 確認コード（otpauth URI）の保存先。account は "shareID:itemID"。
public struct OTPKeychain: OTPStoring {
    public let config: AppConfig
    private let store: SecretKeychain<OTPMetadata>

    public init(config: AppConfig) {
        self.config = config
        store = SecretKeychain(accessGroup: config.keychainAccessGroup,
                               secretService: AppConfig.otpService,
                               metadataService: AppConfig.otpMetadataService,
                               labelPrefix: "Proton OTP")
    }

    public func allMetadata() throws -> [OTPMetadata] { try store.allMetadata() }

    public func save(_ metadata: OTPMetadata, uri: Data) throws {
        try store.save(account: metadata.keychainAccount, label: metadata.displayLabel, metadata: metadata, secret: uri)
    }

    public func delete(recordIdentifier: String) throws {
        try store.delete(account: recordIdentifier)
    }

    public func uri(recordIdentifier: String, context: LAContext) throws -> Data {
        try store.secret(account: recordIdentifier, context: context)
    }
}

// MARK: - 共有設定

/// 親アプリと拡張で共有する設定の保存先（アクセス制御なしの別項目）。
public struct SharedSettingsStore: Sendable {
    public let config: AppConfig

    public init(config: AppConfig) {
        self.config = config
    }

    private func baseQuery() -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: AppConfig.settingsService,
            kSecAttrAccount as String: AppConfig.settingsAccount,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
        if !config.keychainAccessGroup.isEmpty {
            q[kSecAttrAccessGroup as String] = config.keychainAccessGroup
        }
        return q
    }

    public func load() -> SharedSettings {
        var q = baseQuery()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data,
              let s = try? JSONDecoder().decode(SharedSettings.self, from: data) else {
            return SharedSettings()
        }
        return s
    }

    public func save(_ settings: SharedSettings) throws {
        let data = try JSONEncoder().encode(settings)
        let status = SecItemUpdate(baseQuery() as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var q = baseQuery()
            q[kSecValueData as String] = data
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let addStatus = SecItemAdd(q as CFDictionary, nil)
            guard addStatus == errSecSuccess else { throw KeychainError(status: addStatus, operation: "add settings") }
        } else if status != errSecSuccess {
            throw KeychainError(status: status, operation: "update settings")
        }
    }
}
