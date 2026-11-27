import CryptoKit
import Foundation
import Testing
@testable import ProtonPasskeysCore

@Suite struct PasskeyDecoderTests {
    @Test func decodesValidPasskey() throws {
        let f = PasskeyFixture()
        let p = try PasskeyContentDecoder.decode(content: f.content())
        #expect(p.rpID == "example.com")
        #expect(p.userName == "alice@example.com")
        #expect(p.userDisplayName == "Alice")
        #expect(p.credentialID == f.credentialID)
        #expect(p.userHandle == f.userHandle)
        #expect(p.signCount == nil)
        #expect(p.hasHMACSecret == false)
        #expect(p.privateKey == f.key.rawRepresentation)
        #expect(p.publicKeyX == f.x)
        #expect(p.publicKeyY == f.y)
    }

    @Test func descriptionDoesNotLeakSecrets() throws {
        let f = PasskeyFixture()
        let p = try PasskeyContentDecoder.decode(content: f.content())
        let text = "\(p) \(String(reflecting: p))"
        #expect(!text.contains(f.key.rawRepresentation.base64EncodedString()))
        #expect(!text.contains(f.credentialID.base64URLEncodedString))
    }

    @Test func rejectsMismatchedPublicKey() {
        var f = PasskeyFixture()
        f.publicKeyOverride = P256.Signing.PrivateKey().publicKey
        #expect(throws: PasskeyDecodeError.publicKeyMismatch) { try PasskeyContentDecoder.decode(content: f.content()) }
    }

    @Test func verifyKeyPair() throws {
        let k = P256.Signing.PrivateKey()
        let pub = k.publicKey.x963Representation
        let x = pub.subdata(in: 1..<33), y = pub.subdata(in: 33..<65)
        #expect(try PasskeyContentDecoder.verifyKeyPair(privateKey: k.rawRepresentation, x: x, y: y))
        #expect(try !PasskeyContentDecoder.verifyKeyPair(privateKey: k.rawRepresentation, x: y, y: x))
        #expect(throws: PasskeyDecodeError.invalidPrivateKey) {
            try PasskeyContentDecoder.verifyKeyPair(privateKey: Data(repeating: 0, count: 32), x: x, y: y)
        }
    }

    @Test func rejectsUnsupportedVersion() {
        var f = PasskeyFixture()
        f.version = 2
        #expect(throws: PasskeyDecodeError.unsupportedFormatVersion(2)) { try PasskeyContentDecoder.decode(content: f.content()) }
    }

    @Test func rejectsUnsupportedKeyTypeAndAlgorithm() {
        var f = PasskeyFixture()
        f.kty = "OKP"
        #expect(throws: PasskeyDecodeError.unsupportedKeyType("OKP")) { try PasskeyContentDecoder.decode(content: f.content()) }
        f = PasskeyFixture()
        f.alg = "EdDSA"
        #expect(throws: PasskeyDecodeError.unsupportedAlgorithm("EdDSA")) { try PasskeyContentDecoder.decode(content: f.content()) }
    }

    @Test func acceptsNumericKtyAndAlg() throws {
        var f = PasskeyFixture()
        f.kty = 2
        f.alg = -7
        _ = try PasskeyContentDecoder.decode(content: f.content())
    }

    @Test func rejectsWrongCurve() {
        var f = PasskeyFixture()
        f.crvInner = [2] + Array(repeating: 0, count: 15)  // P-384
        #expect(throws: PasskeyDecodeError.unsupportedCurve) { try PasskeyContentDecoder.decode(content: f.content()) }
    }

    @Test func rejectsShortPrivateKey() {
        var f = PasskeyFixture()
        f.dLength = 31
        #expect(throws: PasskeyDecodeError.invalidField("key.d")) { try PasskeyContentDecoder.decode(content: f.content()) }
    }

    @Test func parsesCounterAndHMACSecret() throws {
        var f = PasskeyFixture()
        f.cnt = 42
        f.hmacSecret = .bool(true)
        let p = try PasskeyContentDecoder.decode(content: f.content())
        #expect(p.signCount == 42)
        #expect(p.hasHMACSecret)
    }

    @Test func rejectsGarbage() {
        #expect(throws: PasskeyDecodeError.self) { try PasskeyContentDecoder.decode(content: Data([0xc1])) }
        #expect(throws: PasskeyDecodeError.missingField("v")) {
            try PasskeyContentDecoder.decode(content: TestMsgPack.encode(mpMap(["c": .array([])])))
        }
    }

    @Test func coseIntegerLittleEndianI128() {
        func inner(_ b: [UInt8]) -> MessagePackValue { mpMap(["inner": mpBytes(Data(b))]) }
        #expect(PasskeyContentDecoder.coseInteger(inner([1] + Array(repeating: 0, count: 15))) == 1)
        #expect(PasskeyContentDecoder.coseInteger(inner([0x00, 0x01] + Array(repeating: 0, count: 14))) == 256)
        #expect(PasskeyContentDecoder.coseInteger(inner(Array(repeating: 0xff, count: 16))) == -1)
        #expect(PasskeyContentDecoder.coseInteger(inner(Array(repeating: 0, count: 15) + [1])) == nil)  // 範囲外
        #expect(PasskeyContentDecoder.coseInteger(.uint(1)) == 1)
    }

    @Test func base64URL() {
        let d = Data([0xfb, 0xff, 0xbf, 0x00])
        #expect(d.base64URLEncodedString == "-_-_AA")
        #expect(Data(base64URLEncoded: "-_-_AA") == d)
    }

    @Test func wipeClearsData() {
        var d = Data([1, 2, 3])
        d.wipe()
        #expect(d.isEmpty)
    }
}
