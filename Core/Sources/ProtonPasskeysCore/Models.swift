import Foundation
import os

/// 設定値（Bundle ID / Team ID / Keychain access group）は Config/Shared.xcconfig に集約し、
/// 実行時は各バンドルの Info.plist の `PPKeychainAccessGroup` から読む。
public struct AppConfig: Sendable, Equatable {
    public static let passkeyService = "ProtonPasskeys.passkey"
    public static let metadataService = "ProtonPasskeys.passkey-metadata"
    public static let otpService = "ProtonPasskeys.otp"
    public static let otpMetadataService = "ProtonPasskeys.otp-metadata"
    public static let settingsService = "ProtonPasskeys.settings"
    public static let settingsAccount = "shared"
    public static let logSubsystem = "ProtonPasskeys"

    public let keychainAccessGroup: String

    public init(keychainAccessGroup: String) {
        self.keychainAccessGroup = keychainAccessGroup
    }

    public static func fromMainBundle() -> AppConfig {
        let group = Bundle.main.object(forInfoDictionaryKey: "PPKeychainAccessGroup") as? String ?? ""
        return AppConfig(keychainAccessGroup: group)
    }
}

public enum Log {
    public static let sync = Logger(subsystem: AppConfig.logSubsystem, category: "sync")
    public static let keychain = Logger(subsystem: AppConfig.logSubsystem, category: "keychain")
    public static let provider = Logger(subsystem: AppConfig.logSubsystem, category: "provider")
}

/// Keychain の属性（kSecAttrGeneric）に保存する、秘密でないメタデータ。
/// 拡張は認証前にこれを読んで一覧を作る。
public struct PasskeyMetadata: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var credentialID: Data
    public var rpID: String
    public var userName: String
    public var userDisplayName: String
    public var userHandle: Data
    /// Proton の `key_id`（ASPasskeyCredentialIdentity の recordIdentifier に使う）
    public var recordIdentifier: String
    /// Proton のアイテムタイトル（UI 表示用）
    public var itemTitle: String

    public var id: Data { credentialID }
    public var keychainAccount: String { credentialID.base64URLEncodedString }

    public init(credentialID: Data, rpID: String, userName: String, userDisplayName: String,
                userHandle: Data, recordIdentifier: String, itemTitle: String) {
        self.credentialID = credentialID
        self.rpID = rpID
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.userHandle = userHandle
        self.recordIdentifier = recordIdentifier
        self.itemTitle = itemTitle
    }
}

/// 親アプリと拡張で共有する設定（共有 Keychain に保存）。
public struct SharedSettings: Codable, Equatable, Sendable {
    public var defaultFlags: UInt8
    /// RP ID → flags の上書き
    public var rpFlagOverrides: [String: UInt8]

    public init(defaultFlags: UInt8 = AuthenticatorFlags.syncedPasskey, rpFlagOverrides: [String: UInt8] = [:]) {
        self.defaultFlags = defaultFlags
        self.rpFlagOverrides = rpFlagOverrides
    }

    public func flags(forRP rpID: String) -> UInt8 {
        let f = rpFlagOverrides[rpID.lowercased()] ?? defaultFlags
        return AuthenticatorFlags.isValid(f) ? f : AuthenticatorFlags.syncedPasskey
    }
}
