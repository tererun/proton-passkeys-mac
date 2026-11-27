import CryptoKit
import Foundation
import Testing
@testable import ProtonPasskeysCore

@Suite struct AssertionTests {
    @Test func authenticatorDataLayout() {
        let a = PasskeyAssertion.authenticatorData(rpID: "login.microsoft.com", flags: 0x1D)
        #expect(a.count == 37)
        #expect(a.prefix(32) == Data(SHA256.hash(data: Data("login.microsoft.com".utf8))))
        #expect(a[32] == 0x1D)
        #expect(a.suffix(4) == Data([0, 0, 0, 0]))
        let b = PasskeyAssertion.authenticatorData(rpID: "x", flags: 0x05, signCount: 0x0102_0304)
        #expect(b.suffix(4) == Data([1, 2, 3, 4]))
    }

    @Test(arguments: [AuthenticatorFlags.syncedPasskey, AuthenticatorFlags.deviceBound])
    func signatureVerifiesWithPublicKey(flags: UInt8) throws {
        let key = P256.Signing.PrivateKey()
        let clientDataHash = Data(SHA256.hash(data: Data(#"{"type":"webauthn.get"}"#.utf8)))
        let r = try PasskeyAssertion.make(rpID: "webauthn.io", privateKey: key.rawRepresentation,
                                          clientDataHash: clientDataHash, flags: flags)
        #expect(r.authenticatorData.count == 37)
        #expect(r.authenticatorData[32] == flags)
        let sig = try P256.Signing.ECDSASignature(derRepresentation: r.signature)
        #expect(key.publicKey.isValidSignature(sig, for: r.authenticatorData + clientDataHash))
        // 別のデータでは検証できない
        #expect(!key.publicKey.isValidSignature(sig, for: r.authenticatorData + Data(repeating: 0, count: 32)))
    }

    @Test func endToEndFromDecodedPasskey() throws {
        let f = PasskeyFixture()
        let p = try PasskeyContentDecoder.decode(content: f.content())
        let cdh = Data(repeating: 7, count: 32)
        let r = try PasskeyAssertion.make(rpID: p.rpID, privateKey: p.privateKey, clientDataHash: cdh, flags: 0x1D)
        let pub = try P256.Signing.PublicKey(x963Representation: Data([0x04]) + p.publicKeyX + p.publicKeyY)
        #expect(pub.isValidSignature(try .init(derRepresentation: r.signature), for: r.authenticatorData + cdh))
    }

    @Test func rejectsBadInputs() {
        let key = P256.Signing.PrivateKey().rawRepresentation
        #expect(throws: AssertionError.invalidClientDataHash) {
            try PasskeyAssertion.make(rpID: "a", privateKey: key, clientDataHash: Data(count: 31), flags: 0x1D)
        }
        #expect(throws: AssertionError.invalidFlags(0x15)) {  // BS without BE
            try PasskeyAssertion.make(rpID: "a", privateKey: key, clientDataHash: Data(count: 32), flags: 0x15)
        }
        #expect(throws: AssertionError.invalidPrivateKey) {
            try PasskeyAssertion.make(rpID: "a", privateKey: Data(count: 32), clientDataHash: Data(count: 32), flags: 0x05)
        }
    }

    @Test func flagValidation() {
        #expect(AuthenticatorFlags.isValid(0x1D))
        #expect(AuthenticatorFlags.isValid(0x05))
        #expect(AuthenticatorFlags.isValid(0x0D))  // BE のみ
        #expect(!AuthenticatorFlags.isValid(0x01))  // UV なし
        #expect(!AuthenticatorFlags.isValid(0x15))  // BS without BE
        #expect(!AuthenticatorFlags.isValid(0x45))  // AT
    }

    @Test func sharedSettingsFlags() {
        var s = SharedSettings()
        #expect(s.flags(forRP: "example.com") == 0x1D)
        s.rpFlagOverrides["login.microsoft.com"] = 0x05
        #expect(s.flags(forRP: "Login.Microsoft.com") == 0x05)
        s.defaultFlags = 0x15  // 不正値は既定にフォールバック
        #expect(s.flags(forRP: "example.com") == 0x1D)
    }
}
