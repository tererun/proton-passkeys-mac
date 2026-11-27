import CryptoKit
import Foundation
@testable import ProtonPasskeysCore

/// テスト専用の最小 MessagePack エンコーダ（フィクスチャ組み立て用）
enum TestMsgPack {
    static func encode(_ v: MessagePackValue) -> Data {
        var out = Data()
        write(v, into: &out)
        return out
    }

    private static func be<T: FixedWidthInteger>(_ v: T, _ out: inout Data) {
        withUnsafeBytes(of: v.bigEndian) { out.append(contentsOf: $0) }
    }

    private static func write(_ v: MessagePackValue, into out: inout Data) {
        switch v {
        case .null: out.append(0xc0)
        case .bool(let b): out.append(b ? 0xc3 : 0xc2)
        case .uint(let n):
            switch n {
            case 0...0x7f: out.append(UInt8(n))
            case 0...0xff: out.append(0xcc); out.append(UInt8(n))
            case 0...0xffff: out.append(0xcd); be(UInt16(n), &out)
            case 0...0xffff_ffff: out.append(0xce); be(UInt32(n), &out)
            default: out.append(0xcf); be(n, &out)
            }
        case .int(let n):
            switch n {
            case 0...: write(.uint(UInt64(n)), into: &out)
            case -32 ..< 0: out.append(UInt8(bitPattern: Int8(n)))
            case Int64(Int8.min)...: out.append(0xd0); out.append(UInt8(bitPattern: Int8(n)))
            case Int64(Int16.min)...: out.append(0xd1); be(Int16(n), &out)
            case Int64(Int32.min)...: out.append(0xd2); be(Int32(n), &out)
            default: out.append(0xd3); be(n, &out)
            }
        case .string(let s):
            let d = Data(s.utf8)
            switch d.count {
            case 0...31: out.append(0xa0 | UInt8(d.count))
            case 0...0xff: out.append(0xd9); out.append(UInt8(d.count))
            case 0...0xffff: out.append(0xda); be(UInt16(d.count), &out)
            default: out.append(0xdb); be(UInt32(d.count), &out)
            }
            out.append(d)
        case .binary(let d):
            switch d.count {
            case 0...0xff: out.append(0xc4); out.append(UInt8(d.count))
            case 0...0xffff: out.append(0xc5); be(UInt16(d.count), &out)
            default: out.append(0xc6); be(UInt32(d.count), &out)
            }
            out.append(d)
        case .array(let a):
            switch a.count {
            case 0...15: out.append(0x90 | UInt8(a.count))
            case 0...0xffff: out.append(0xdc); be(UInt16(a.count), &out)
            default: out.append(0xdd); be(UInt32(a.count), &out)
            }
            a.forEach { write($0, into: &out) }
        case .map(let m):
            switch m.count {
            case 0...15: out.append(0x80 | UInt8(m.count))
            case 0...0xffff: out.append(0xde); be(UInt16(m.count), &out)
            default: out.append(0xdf); be(UInt32(m.count), &out)
            }
            m.forEach { write($0.key, into: &out); write($0.value, into: &out) }
        }
    }
}

extension MessagePackValue: ExpressibleByStringLiteral, ExpressibleByIntegerLiteral, ExpressibleByNilLiteral {
    public init(stringLiteral value: String) { self = .string(value) }
    public init(integerLiteral value: Int64) { self = value < 0 ? .int(value) : .uint(UInt64(value)) }
    public init(nilLiteral: ()) { self = .null }
}

func mpMap(_ pairs: KeyValuePairs<String, MessagePackValue>) -> MessagePackValue {
    .map(pairs.map { MessagePackPair(.string($0.key), $0.value) })
}

/// rmp-serde の Vec<u8> 表現（uint 配列）
func mpBytes(_ d: Data) -> MessagePackValue {
    .array(d.map { .uint(UInt64($0)) })
}

/// §3.2 と同形式のパスキー content を組み立てる
struct PasskeyFixture {
    var key = P256.Signing.PrivateKey()
    var publicKeyOverride: P256.Signing.PublicKey?
    var version: Int64 = 1
    var kty: MessagePackValue = "EC2"
    var alg: MessagePackValue = "ES256"
    var crvInner: [UInt8] = [1] + Array(repeating: 0, count: 15)
    var rpID = "example.com"
    var userName = "alice@example.com"
    var credentialID = Data((0..<16).map { UInt8($0) })
    var userHandle = Data("user-handle-1".utf8)
    var cnt: MessagePackValue = nil
    var hmacSecret: MessagePackValue = nil
    var dLength = 32

    var x: Data { (publicKeyOverride ?? key.publicKey).x963Representation.subdata(in: 1..<33) }
    var y: Data { (publicKeyOverride ?? key.publicKey).x963Representation.subdata(in: 33..<65) }

    func innerValue() -> MessagePackValue {
        func label(_ n: Int64) -> MessagePackValue { mpMap(["t": "int", "c": .int(n)]) }
        let d = key.rawRepresentation.prefix(dLength)
        let coseKey = mpMap([
            "kty": mpMap(["t": "assign", "c": kty]),
            "kid": .array([]),
            "alg": mpMap(["t": "assign", "c": alg]),
            "kops": .array([]),
            "biv": .array([]),
            "par": .array([
                .array([label(-1), mpMap(["t": "int", "c": mpMap(["inner": mpBytes(Data(crvInner))])])]),
                .array([label(-2), mpMap(["t": "bytes", "c": mpBytes(x)])]),
                .array([label(-3), mpMap(["t": "bytes", "c": mpBytes(y)])]),
                .array([label(-4), mpMap(["t": "bytes", "c": mpBytes(Data(d))])]),
            ]),
        ])
        return mpMap([
            "key": coseKey,
            "cid": mpBytes(credentialID),
            "rid": .string(rpID),
            "uhd": mpBytes(userHandle),
            "cnt": cnt,
            "ext": mpMap(["hmac_secret": hmacSecret]),
            "udn": "Alice",
            "un": .string(userName),
        ])
    }

    func content() -> Data {
        let inner = TestMsgPack.encode(innerValue())
        return TestMsgPack.encode(mpMap(["c": mpBytes(inner), "v": .uint(UInt64(version))]))
    }
}

func fixtureData(_ name: String) throws -> Data {
    guard let url = Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures") else {
        throw CocoaError(.fileNoSuchFile)
    }
    return try Data(contentsOf: url)
}
