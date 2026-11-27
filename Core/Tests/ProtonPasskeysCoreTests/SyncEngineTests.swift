import Foundation
import Testing
@testable import ProtonPasskeysCore

/// tools/gen_fixture.py で生成したフィクスチャ（pass-cli 出力と同形式）を使ったテスト
@Suite struct PassCLIParsingTests {
    @Test func parsesVaultList() throws {
        let vaults = try PassCLIParser.vaults(from: fixtureData("vault_list"))
        #expect(vaults == [PassVault(name: "Personal", vaultID: "VAULT_TEST", shareID: "SHARE_TEST")])
    }

    @Test func filtersItems() throws {
        let items = try PassCLIParser.loginItemsWithPasskeys(from: fixtureData("item_list"))
        // Trashed・パスキーなし・Login 以外は除外
        #expect(items.map(\.itemID) == ["ITEM_OK", "ITEM_MISMATCH", "ITEM_V2", "ITEM_ES384"])
        #expect(items[0].passkeys[0].keyID == "KEY_OK")
        #expect(items[0].passkeys[0].rpID == "webauthn.io")
    }

    @Test func pythonGeneratedPasskeyDecodes() throws {
        let items = try PassCLIParser.loginItemsWithPasskeys(from: fixtureData("item_list"))
        let p = try PasskeyContentDecoder.decode(content: Data(items[0].passkeys[0].content))
        #expect(p.rpID == "webauthn.io")
        #expect(p.userName == "alice@example.com")
        #expect(p.credentialID.count == 16)
        #expect(p.userHandle.count == 32)

        #expect(throws: PasskeyDecodeError.publicKeyMismatch) {
            try PasskeyContentDecoder.decode(content: Data(items[1].passkeys[0].content))
        }
        #expect(throws: PasskeyDecodeError.unsupportedFormatVersion(2)) {
            try PasskeyContentDecoder.decode(content: Data(items[2].passkeys[0].content))
        }
        #expect(throws: PasskeyDecodeError.unsupportedAlgorithm("ES384")) {
            try PasskeyContentDecoder.decode(content: Data(items[3].passkeys[0].content))
        }
    }

    @Test func parsesTOTPFields() throws {
        let items = try PassCLIParser.loginItems(from: fixtureData("item_list"))
        let t = try #require(items.first { $0.itemID == "ITEM_TOTP" })
        #expect(t.totpURI.hasPrefix("otpauth://totp/GitHub"))
        #expect(t.customTOTPs.map(\.name) == ["確認コード"])
        #expect(t.customTOTPs[0].uri.contains("issuer=Backup"))
        #expect(t.extraFieldNames == ["確認コード", "PIN", "メモ"])
        #expect(t.urls == ["https://github.com/login"])
        #expect(!items.contains { $0.itemID == "ITEM_TRASHED" })
    }

    @Test func uniqueFieldName() {
        #expect(PassCLIClient.uniqueFieldName("GitHub", existing: []) == "GitHub")
        #expect(PassCLIClient.uniqueFieldName("GitHub", existing: ["GitHub", "GitHub 2"]) == "GitHub 3")
        #expect(PassCLIClient.uniqueFieldName("  ", existing: []) == "確認コード")
        // NFD で保存された名前とも重複扱い
        let nfd = "確認コード".decomposedStringWithCanonicalMapping
        #expect(PassCLIClient.uniqueFieldName("確認コード", existing: [nfd]) == "確認コード 2")
        #expect(PassCLIClient.uniqueFieldName("a=b", existing: []) == "a-b")
    }

    @Test func rejectsInvalidJSON() {
        #expect(throws: PassCLIError.self) { try PassCLIParser.vaults(from: Data("nope".utf8)) }
        #expect(throws: PassCLIError.self) { try PassCLIParser.loginItemsWithPasskeys(from: Data("{}".utf8)) }
    }

    @Test func classifiesLoginErrors() {
        #expect(PassCLIError.classify(status: 1, stderr: "Error: not logged in") == .notLoggedIn("Error: not logged in"))
        #expect(PassCLIError.classify(status: 2, stderr: "boom") == .failed(status: 2, message: "boom"))
    }
}

// MARK: - SyncEngine

private struct FakeCLI: PassCLIProviding {
    var vaults: [PassVault]
    var items: [String: [PassLoginItem]]
    var failing: Set<String> = []

    func listVaults() async throws -> [PassVault] { vaults }
    func listLoginItems(shareID: String) async throws -> [PassLoginItem] {
        if failing.contains(shareID) { throw PassCLIError.failed(status: 1, message: "x") }
        return items[shareID] ?? []
    }
}

private final class MemoryStore: PasskeyStoring, @unchecked Sendable {
    var items: [Data: (PasskeyMetadata, Data)] = [:]
    var saves = 0
    func allMetadata() throws -> [PasskeyMetadata] { items.values.map(\.0) }
    func save(_ metadata: PasskeyMetadata, privateKey: Data) throws {
        saves += 1
        items[metadata.credentialID] = (metadata, privateKey)
    }
    func delete(credentialID: Data) throws { items[credentialID] = nil }
}

private final class FakeRegistrar: CredentialIdentityRegistering, @unchecked Sendable {
    var last: [PasskeyMetadata] = []
    var lastOTP: [OTPMetadata] = []
    func replaceIdentities(passkeys: [PasskeyMetadata], otps: [OTPMetadata]) async throws -> IdentityRegistrationStatus {
        last = passkeys
        lastOTP = otps
        return .registered(count: passkeys.count + otps.count)
    }
}

private final class MemoryOTPStore: OTPStoring, @unchecked Sendable {
    var items: [String: (OTPMetadata, Data)] = [:]
    var saves = 0
    func allMetadata() throws -> [OTPMetadata] { items.values.map(\.0) }
    func save(_ metadata: OTPMetadata, uri: Data) throws {
        saves += 1
        items[metadata.recordIdentifier] = (metadata, uri)
    }
    func delete(recordIdentifier: String) throws { items[recordIdentifier] = nil }
}

@Suite struct SyncEngineTests {
    func item(_ id: String, title: String, _ fixtures: [PasskeyFixture]) -> PassLoginItem {
        PassLoginItem(itemID: id, shareID: "S", title: title, state: "Active",
                      passkeys: fixtures.enumerated().map { i, f in
                          PassCLIPasskey(keyID: "\(id)-\(i)", content: [UInt8](f.content()), rpID: f.rpID)
                      })
    }

    @Test func fullAndDifferentialSync() async throws {
        var a = PasskeyFixture(); a.rpID = "a.example"; a.credentialID = Data(repeating: 1, count: 16)
        var b = PasskeyFixture(); b.rpID = "b.example"; b.credentialID = Data(repeating: 2, count: 16)
        var bad = PasskeyFixture(); bad.version = 9; bad.credentialID = Data(repeating: 3, count: 16)

        let store = MemoryStore()
        let registrar = FakeRegistrar()
        let vault = PassVault(name: "V", vaultID: "V", shareID: "S")
        var cli = FakeCLI(vaults: [vault], items: ["S": [item("I1", title: "A", [a, bad]), item("I2", title: "B", [b])]])

        var r = try await SyncEngine(cli: cli, store: store, registrar: registrar).sync()
        #expect(r.added == 2)
        #expect(r.skipped.count == 1)
        #expect(r.skipped[0].reason.contains("v=9"))
        #expect(store.items[a.credentialID]?.1 == a.key.rawRepresentation)
        #expect(store.items[a.credentialID]?.0.recordIdentifier == "I1-0")
        #expect(registrar.last.map(\.rpID) == ["a.example", "b.example"])
        #expect(r.identityStatus == .registered(count: 2))

        // 2 回目: 変化なし → 保存し直さない
        let savesBefore = store.saves
        r = try await SyncEngine(cli: cli, store: store, registrar: registrar).sync()
        #expect(r.unchanged == 2 && r.added == 0 && r.removed == 0)
        #expect(store.saves == savesBefore)

        // b が Proton から消えた → Keychain からも削除
        cli.items["S"] = [item("I1", title: "A renamed", [a])]
        r = try await SyncEngine(cli: cli, store: store, registrar: registrar).sync()
        #expect(r.removed == 1)
        #expect(r.updated == 1)  // タイトル変更
        #expect(store.items[b.credentialID] == nil)
        #expect(registrar.last.map(\.rpID) == ["a.example"])
    }

    @Test func doesNotDeleteWhenAVaultFails() async throws {
        let a = PasskeyFixture()
        let store = MemoryStore()
        try store.save(PasskeyMetadata(credentialID: a.credentialID, rpID: a.rpID, userName: "", userDisplayName: "",
                                       userHandle: Data(), recordIdentifier: "", itemTitle: ""),
                       privateKey: a.key.rawRepresentation)
        let cli = FakeCLI(vaults: [PassVault(name: "V", vaultID: "V", shareID: "S")], items: [:], failing: ["S"])
        await #expect(throws: PassCLIError.self) {
            try await SyncEngine(cli: cli, store: store, registrar: FakeRegistrar()).sync()
        }
        #expect(store.items.count == 1)
    }

    @Test func deduplicatesCredentialIDs() async throws {
        let a = PasskeyFixture()
        let store = MemoryStore()
        let cli = FakeCLI(vaults: [PassVault(name: "V", vaultID: "V", shareID: "S")],
                          items: ["S": [item("I1", title: "A", [a]), item("I2", title: "copy", [a])]])
        let r = try await SyncEngine(cli: cli, store: store, registrar: FakeRegistrar()).sync()
        #expect(r.added == 1)
        #expect(store.items.count == 1)
    }

    @Test func syncsOneTimeCodes() async throws {
        let uri1 = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
        let uri2 = "otpauth://totp/bob?secret=GEZDGNBVGY3TQOJQ"
        func login(_ id: String, _ uri: String, urls: [String] = []) -> PassLoginItem {
            PassLoginItem(itemID: id, shareID: "S", title: id, state: "Active", username: "u-\(id)",
                          urls: urls, totpURI: uri, passkeys: [])
        }
        let store = MemoryStore()
        let otp = MemoryOTPStore()
        let registrar = FakeRegistrar()
        let vault = PassVault(name: "Personal", vaultID: "V", shareID: "S")
        var cli = FakeCLI(vaults: [vault], items: ["S": [
            login("A", uri1, urls: ["https://github.com/login", "https://www.github.com"]),
            login("B", uri2),
            login("C", ""),
            login("D", "otpauth://hotp/x?secret=JBSWY3DP"),
        ]])

        var r = try await SyncEngine(cli: cli, store: store, otpStore: otp, registrar: registrar).sync()
        #expect(r.otpCounts.added == 2)
        #expect(r.skipped.count == 1)  // hotp
        #expect(r.catalog.count == 4)
        #expect(r.catalog.first { $0.itemID == "A" }?.hasTOTP == true)
        #expect(r.catalog.first { $0.itemID == "C" }?.hasTOTP == false)
        #expect(r.catalog.allSatisfy { $0.vaultName == "Personal" })
        let a = try #require(otp.items["S:A"])
        #expect(a.0.domains == ["github.com"])
        #expect(a.0.displayLabel == "GitHub (alice)")
        #expect(String(decoding: a.1, as: UTF8.self) == uri1)
        #expect(otp.items["S:B"]?.0.accountName == "bob")
        #expect(registrar.lastOTP.count == 2)

        // 変化なし → 保存し直さない
        let saves = otp.saves
        r = try await SyncEngine(cli: cli, store: store, otpStore: otp, registrar: registrar).sync()
        #expect(r.otpCounts.unchanged == 2)
        #expect(otp.saves == saves)

        // secret が変わった → 更新、消えた → 削除
        cli.items["S"] = [login("A", uri1.replacingOccurrences(of: "JBSWY3DPEHPK3PXP", with: "KRSXG5CTMVRXEZLU"))]
        r = try await SyncEngine(cli: cli, store: store, otpStore: otp, registrar: registrar).sync()
        #expect(r.otpCounts.updated == 1)
        #expect(r.otpCounts.removed == 1)
        #expect(otp.items.count == 1)

        // カスタム TOTP 欄も別の確認コードとして取り込む
        var withCustom = login("A", uri1.replacingOccurrences(of: "JBSWY3DPEHPK3PXP", with: "KRSXG5CTMVRXEZLU"))
        withCustom.customTOTPs = [.init(name: "予備", uri: uri2)]
        cli.items["S"] = [withCustom]
        r = try await SyncEngine(cli: cli, store: store, otpStore: otp, registrar: registrar).sync()
        #expect(r.otpCounts.added == 1 && r.otpCounts.unchanged == 1)
        #expect(otp.items["S:A#予備"]?.0.fieldName == "予備")
        #expect(otp.items["S:A#予備"]?.0.displayLabel == "A (bob) – 予備")
        #expect(r.catalog.first?.hasTOTP == true)

        // 無効化 → すべて削除
        r = try await SyncEngine(cli: cli, store: store, otpStore: otp, registrar: registrar, includeOTP: false).sync()
        #expect(r.otpCounts.removed == 2)
        #expect(otp.items.isEmpty)
        #expect(registrar.lastOTP.isEmpty)
    }
}
