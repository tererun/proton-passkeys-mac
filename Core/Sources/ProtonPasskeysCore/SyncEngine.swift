import AuthenticationServices
import Foundation

public struct SkippedPasskey: Sendable, Equatable, Identifiable {
    public let id = UUID()
    public let itemTitle: String
    public let rpID: String
    public let reason: String

    public static func == (a: Self, b: Self) -> Bool {
        a.itemTitle == b.itemTitle && a.rpID == b.rpID && a.reason == b.reason
    }
}

public enum IdentityRegistrationStatus: Sendable, Equatable {
    case registered(count: Int)
    /// 「自動入力とパスワード」で拡張が未有効
    case providerDisabled
}

/// 確認コードの設定先を選ぶための、Login アイテムの非秘密な要約
public struct LoginSummary: Sendable, Hashable, Identifiable {
    public let shareID: String
    public let itemID: String
    public let vaultName: String
    public let title: String
    public let username: String
    public let email: String
    public let urls: [String]
    public let hasTOTP: Bool
    public let hasPasskey: Bool

    public var id: String { "\(shareID):\(itemID)" }

    public init(shareID: String, itemID: String, vaultName: String, title: String, username: String,
                email: String, urls: [String], hasTOTP: Bool, hasPasskey: Bool) {
        self.shareID = shareID
        self.itemID = itemID
        self.vaultName = vaultName
        self.title = title
        self.username = username
        self.email = email
        self.urls = urls
        self.hasTOTP = hasTOTP
        self.hasPasskey = hasPasskey
    }
}

public struct SyncCounts: Sendable, Equatable {
    public var added = 0
    public var updated = 0
    public var removed = 0
    public var unchanged = 0
}

public struct SyncReport: Sendable {
    public var vaults: [PassVault] = []
    public var passkeyCounts = SyncCounts()
    public var otpCounts = SyncCounts()
    public var skipped: [SkippedPasskey] = []
    public var identityStatus: IdentityRegistrationStatus = .registered(count: 0)
    public var current: [PasskeyMetadata] = []
    public var currentOTP: [OTPMetadata] = []
    public var catalog: [LoginSummary] = []

    // 互換用
    public var added: Int { passkeyCounts.added }
    public var updated: Int { passkeyCounts.updated }
    public var removed: Int { passkeyCounts.removed }
    public var unchanged: Int { passkeyCounts.unchanged }
}

public protocol CredentialIdentityRegistering: Sendable {
    func replaceIdentities(passkeys: [PasskeyMetadata], otps: [OTPMetadata]) async throws -> IdentityRegistrationStatus
}

/// `ASCredentialIdentityStore` への登録
public struct SystemCredentialIdentityRegistrar: CredentialIdentityRegistering {
    public init() {}

    public func replaceIdentities(passkeys: [PasskeyMetadata], otps: [OTPMetadata]) async throws -> IdentityRegistrationStatus {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return .providerDisabled }
        var identities: [any ASCredentialIdentity] = passkeys.map {
            ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: $0.rpID,
                userName: $0.userName,
                credentialID: $0.credentialID,
                userHandle: $0.userHandle,
                recordIdentifier: $0.recordIdentifier
            )
        }
        if #available(macOS 15.0, *) {
            for otp in otps {
                for domain in otp.domains {
                    identities.append(ASOneTimeCodeCredentialIdentity(
                        serviceIdentifier: ASCredentialServiceIdentifier(identifier: domain, type: .domain),
                        label: otp.displayLabel,
                        recordIdentifier: otp.recordIdentifier
                    ))
                }
            }
        }
        try await store.replaceCredentialIdentities(identities)
        return .registered(count: identities.count)
    }
}

/// pass-cli → デコード・検証 → 共有 Keychain → ASCredentialIdentityStore
public struct SyncEngine: Sendable {
    public let cli: any PassCLIProviding
    public let store: any PasskeyStoring
    public let otpStore: (any OTPStoring)?
    public let registrar: any CredentialIdentityRegistering
    /// false なら確認コードは取り込まず、既存分も削除する
    public let includeOTP: Bool

    public init(cli: any PassCLIProviding, store: any PasskeyStoring, otpStore: (any OTPStoring)? = nil,
                registrar: any CredentialIdentityRegistering, includeOTP: Bool = true) {
        self.cli = cli
        self.store = store
        self.otpStore = otpStore
        self.registrar = registrar
        self.includeOTP = includeOTP
    }

    public func sync() async throws -> SyncReport {
        var report = SyncReport()

        // 1. 収集。1 つでも vault の取得に失敗したら中断する（部分結果で Keychain を消さないため）
        let vaults = try await cli.listVaults()
        report.vaults = vaults
        var freshPasskeys: [Data: (PasskeyMetadata, Data)] = [:]
        var passkeyOrder: [Data] = []
        var freshOTP: [String: (OTPMetadata, Data)] = [:]
        var otpOrder: [String] = []
        defer {
            for key in freshPasskeys.keys { freshPasskeys[key]?.1.wipe() }
            for key in freshOTP.keys { freshOTP[key]?.1.wipe() }
        }

        for vault in vaults {
            let items = try await cli.listLoginItems(shareID: vault.shareID)
            for var item in items {
                report.catalog.append(LoginSummary(
                    shareID: item.shareID, itemID: item.itemID, vaultName: vault.name, title: item.title,
                    username: item.username, email: item.email, urls: item.urls,
                    hasTOTP: !item.totpURI.isEmpty || !item.customTOTPs.isEmpty, hasPasskey: !item.passkeys.isEmpty))

                collectPasskeys(from: &item, into: &freshPasskeys, order: &passkeyOrder, report: &report)
                if includeOTP, otpStore != nil {
                    collectOTP(from: item, into: &freshOTP, order: &otpOrder, report: &report)
                }
            }
        }

        // 4-5. 差分同期（パスキー）
        let existing = try store.allMetadata()
        let existingByID = Dictionary(existing.map { ($0.credentialID, $0) }, uniquingKeysWith: { a, _ in a })
        for old in existing where freshPasskeys[old.credentialID] == nil {
            try store.delete(credentialID: old.credentialID)
            report.passkeyCounts.removed += 1
            Log.sync.info("removed rp=\(old.rpID, privacy: .public) cid=\(old.credentialID.redactedID, privacy: .public)")
        }
        for cid in passkeyOrder {
            guard let (meta, key) = freshPasskeys[cid] else { continue }
            if let old = existingByID[cid] {
                if old == meta {
                    report.passkeyCounts.unchanged += 1
                } else {
                    try store.save(meta, privateKey: key)
                    report.passkeyCounts.updated += 1
                }
            } else {
                try store.save(meta, privateKey: key)
                report.passkeyCounts.added += 1
                Log.sync.info("added rp=\(meta.rpID, privacy: .public) user=\(meta.userName, privacy: .private) cid=\(cid.redactedID, privacy: .public)")
            }
        }

        // 差分同期（確認コード）
        if let otpStore {
            let existingOTP = try otpStore.allMetadata()
            let existingOTPByID = Dictionary(existingOTP.map { ($0.recordIdentifier, $0) }, uniquingKeysWith: { a, _ in a })
            for old in existingOTP where freshOTP[old.recordIdentifier] == nil {
                try otpStore.delete(recordIdentifier: old.recordIdentifier)
                report.otpCounts.removed += 1
            }
            for rid in otpOrder {
                guard let (meta, uri) = freshOTP[rid] else { continue }
                if let old = existingOTPByID[rid] {
                    if old == meta {
                        report.otpCounts.unchanged += 1
                    } else {
                        try otpStore.save(meta, uri: uri)
                        report.otpCounts.updated += 1
                    }
                } else {
                    try otpStore.save(meta, uri: uri)
                    report.otpCounts.added += 1
                }
            }
        }

        // 6. Identity 登録（パスキーと確認コードをまとめて置き換える）
        report.current = passkeyOrder.compactMap { freshPasskeys[$0]?.0 }
        report.currentOTP = otpOrder.compactMap { freshOTP[$0]?.0 }
        report.identityStatus = try await registrar.replaceIdentities(passkeys: report.current, otps: report.currentOTP)
        return report
    }

    private func collectPasskeys(from item: inout PassLoginItem, into fresh: inout [Data: (PasskeyMetadata, Data)],
                                 order: inout [Data], report: inout SyncReport) {
        for i in item.passkeys.indices {
            let rpHint = item.passkeys[i].rpID ?? "?"
            var content = Data(item.passkeys[i].content)
            item.passkeys[i].content.wipe()
            defer { content.wipe() }

            // 2-3. デコード・形式チェック・鍵ペア検証
            var decoded: DecodedPasskey
            do {
                decoded = try PasskeyContentDecoder.decode(content: content)
            } catch {
                let reason = (error as? PasskeyDecodeError)?.description ?? "デコード失敗"
                Log.sync.error("skip rp=\(rpHint, privacy: .public): \(reason, privacy: .public)")
                report.skipped.append(SkippedPasskey(itemTitle: item.title, rpID: rpHint, reason: reason))
                continue
            }
            if decoded.hasHMACSecret {
                Log.sync.info("rp=\(decoded.rpID, privacy: .public): hmac-secret は v1 では非対応（無視）")
            }
            if fresh[decoded.credentialID] != nil {
                Log.sync.info("重複した credential を無視 cid=\(decoded.credentialID.redactedID, privacy: .public)")
                decoded.wipePrivateKey()
                continue
            }
            let meta = PasskeyMetadata(
                credentialID: decoded.credentialID,
                rpID: decoded.rpID,
                userName: decoded.userName,
                userDisplayName: decoded.userDisplayName,
                userHandle: decoded.userHandle,
                recordIdentifier: item.passkeys[i].keyID,
                itemTitle: item.title
            )
            fresh[decoded.credentialID] = (meta, decoded.privateKey)
            order.append(decoded.credentialID)
            decoded.wipePrivateKey()
        }
    }

    private func collectOTP(from item: PassLoginItem, into fresh: inout [String: (OTPMetadata, Data)],
                            order: inout [String], report: inout SyncReport) {
        var domains: [String] = []
        for url in item.urls {
            if let host = DomainUtil.host(from: url), !domains.contains(host) { domains.append(host) }
        }
        // 標準の totp_uri と、カスタムの TOTP 欄
        var sources: [(field: String?, uri: String)] = []
        if !item.totpURI.isEmpty { sources.append((nil, item.totpURI)) }
        sources += item.customTOTPs.map { ($0.name, $0.uri) }

        for source in sources {
            let parsed: OTPAuthURI
            do {
                parsed = try OTPAuthURI(parsing: source.uri)
            } catch {
                let reason = (error as? OTPError)?.description ?? "確認コードを解釈できません"
                report.skipped.append(SkippedPasskey(itemTitle: item.title, rpID: "確認コード", reason: reason))
                continue
            }
            let fallbackAccount = item.username.isEmpty ? item.email : item.username
            let meta = OTPMetadata(shareID: item.shareID, itemID: item.itemID, fieldName: source.field,
                                   itemTitle: item.title, issuer: parsed.issuer,
                                   accountName: parsed.accountName ?? fallbackAccount,
                                   domains: domains, secretDigest: source.uri.sha256Hex)
            guard fresh[meta.recordIdentifier] == nil else { continue }
            fresh[meta.recordIdentifier] = (meta, Data(source.uri.utf8))
            order.append(meta.recordIdentifier)
        }
    }
}
