import CryptoKit
import Foundation

/// Proton Pass のパスキー `content` をデコード・検証した結果。
///
/// `privateKey` は秘密情報。ログや `description` に出さないこと。
public struct DecodedPasskey: Sendable {
    public let credentialID: Data
    public let rpID: String
    public let userHandle: Data
    public let userName: String
    public let userDisplayName: String
    /// `cnt`。nil の場合あり。ローカルでは増やさない
    public let signCount: Int64?
    /// `ext.hmac_secret` が非 nil か（v1 では無視）
    public let hasHMACSecret: Bool
    public let publicKeyX: Data
    public let publicKeyY: Data
    /// P-256 秘密鍵スカラー d（32 バイト）
    public var privateKey: Data

    public mutating func wipePrivateKey() {
        privateKey.wipe()
    }
}

extension DecodedPasskey: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "DecodedPasskey(rp: \(rpID), credential: \(credentialID.redactedID))"
    }
    public var debugDescription: String { description }
}

/// デコード失敗の理由。秘密値を含めないこと。
public enum PasskeyDecodeError: Error, Equatable, CustomStringConvertible {
    case messagePack(MessagePackError)
    case unsupportedFormatVersion(Int64?)
    case missingField(String)
    case invalidField(String)
    case unsupportedKeyType(String)
    case unsupportedAlgorithm(String)
    case unsupportedCurve
    case invalidPrivateKey
    case publicKeyMismatch

    public var description: String {
        switch self {
        case .messagePack(let e): e.description
        case .unsupportedFormatVersion(let v): "未対応のフォーマットバージョン v=\(v.map(String.init) ?? "nil")"
        case .missingField(let f): "フィールドがありません: \(f)"
        case .invalidField(let f): "フィールドの形式が不正: \(f)"
        case .unsupportedKeyType(let t): "未対応の鍵種別 kty=\(t)"
        case .unsupportedAlgorithm(let a): "未対応のアルゴリズム alg=\(a)"
        case .unsupportedCurve: "未対応の曲線（P-256 以外）"
        case .invalidPrivateKey: "秘密鍵が不正"
        case .publicKeyMismatch: "秘密鍵から導出した公開鍵が x,y と一致しない"
        }
    }
}

public enum PasskeyContentDecoder {
    /// COSE パラメータラベル
    enum COSELabel {
        static let crv: Int64 = -1
        static let x: Int64 = -2
        static let y: Int64 = -3
        static let d: Int64 = -4
    }

    /// `item.content.content.Login.passkeys[].content` のバイト列をデコードし、鍵ペアを検証する。
    public static func decode(content: Data) throws -> DecodedPasskey {
        let outer = try unpack(content)
        guard let version = outer["v"] else { throw PasskeyDecodeError.missingField("v") }
        guard version.integerValue == 1 else {
            throw PasskeyDecodeError.unsupportedFormatVersion(version.integerValue)
        }
        guard let c = outer["c"] else { throw PasskeyDecodeError.missingField("c") }
        var innerBytes = try bytes(c, field: "c")
        defer { innerBytes.wipe() }

        let inner = try unpack(innerBytes)
        guard let key = inner["key"] else { throw PasskeyDecodeError.missingField("key") }

        // kty / alg（`t` の文字列ではなく `c` の中身で判定）
        let kty = key["kty"]?["c"]
        guard kty == .string("EC2") || kty?.integerValue == 2 else {
            throw PasskeyDecodeError.unsupportedKeyType(describe(kty))
        }
        let alg = key["alg"]?["c"]
        guard alg == .string("ES256") || alg?.integerValue == -7 else {
            throw PasskeyDecodeError.unsupportedAlgorithm(describe(alg))
        }

        let params = try parseParams(key)
        guard let crvValue = params[COSELabel.crv], coseInteger(crvValue) == 1 else {
            throw PasskeyDecodeError.unsupportedCurve
        }
        let x = try paramBytes(params, COSELabel.x, name: "x", length: 32)
        let y = try paramBytes(params, COSELabel.y, name: "y", length: 32)
        var d = try paramBytes(params, COSELabel.d, name: "d", length: 32)

        guard try verifyKeyPair(privateKey: d, x: x, y: y) else {
            d.wipe()
            throw PasskeyDecodeError.publicKeyMismatch
        }

        guard let cid = inner["cid"] else { throw PasskeyDecodeError.missingField("cid") }
        guard let rid = inner["rid"]?.stringValue, !rid.isEmpty else {
            throw PasskeyDecodeError.missingField("rid")
        }
        guard let uhd = inner["uhd"] else { throw PasskeyDecodeError.missingField("uhd") }
        let credentialID = try bytes(cid, field: "cid")
        guard !credentialID.isEmpty else { throw PasskeyDecodeError.invalidField("cid") }

        let cnt: Int64?
        switch inner["cnt"] {
        case nil, .null?: cnt = nil
        case let v?:
            guard let n = v.integerValue else { throw PasskeyDecodeError.invalidField("cnt") }
            cnt = n
        }
        let hmac = inner["ext"]?["hmac_secret"]
        let hasHMAC = !(hmac == nil || hmac == .null)

        return DecodedPasskey(
            credentialID: credentialID,
            rpID: rid,
            userHandle: try bytes(uhd, field: "uhd"),
            userName: inner["un"]?.stringValue ?? "",
            userDisplayName: inner["udn"]?.stringValue ?? "",
            signCount: cnt,
            hasHMACSecret: hasHMAC,
            publicKeyX: x,
            publicKeyY: y,
            privateKey: d
        )
    }

    /// d から公開鍵を導出し、x,y と一致するか。
    public static func verifyKeyPair(privateKey d: Data, x: Data, y: Data) throws -> Bool {
        let key: P256.Signing.PrivateKey
        do {
            key = try P256.Signing.PrivateKey(rawRepresentation: d)
        } catch {
            throw PasskeyDecodeError.invalidPrivateKey
        }
        // x963: 0x04 || X(32) || Y(32)
        let pub = key.publicKey.x963Representation
        guard pub.count == 65 else { return false }
        let px = pub.subdata(in: 1..<33)
        let py = pub.subdata(in: 33..<65)
        return constantTimeEqual(px, x) && constantTimeEqual(py, y)
    }

    // MARK: - Helpers

    private static func unpack(_ data: Data) throws -> MessagePackValue {
        do {
            return try MessagePackDecoder.decode(data)
        } catch let e as MessagePackError {
            throw PasskeyDecodeError.messagePack(e)
        }
    }

    private static func bytes(_ v: MessagePackValue, field: String) throws -> Data {
        do {
            return try v.bytes()
        } catch {
            throw PasskeyDecodeError.invalidField(field)
        }
    }

    /// `par: [[label, value], ...]` を label(Int) → value(`c` の中身) にする
    private static func parseParams(_ key: MessagePackValue) throws -> [Int64: MessagePackValue] {
        guard let par = key["par"]?.arrayValue else { throw PasskeyDecodeError.missingField("key.par") }
        var out: [Int64: MessagePackValue] = [:]
        for entry in par {
            guard let pair = entry.arrayValue, pair.count == 2 else {
                throw PasskeyDecodeError.invalidField("key.par")
            }
            // label は {t, c: int} を想定。素の int も許容
            let labelValue = pair[0]["c"] ?? pair[0]
            guard let label = labelValue.integerValue else { continue }  // 文字列ラベル等は無視
            guard let value = pair[1]["c"] else { throw PasskeyDecodeError.invalidField("key.par.value") }
            out[label] = value
        }
        return out
    }

    private static func paramBytes(_ params: [Int64: MessagePackValue], _ label: Int64, name: String, length: Int) throws -> Data {
        guard let v = params[label] else { throw PasskeyDecodeError.missingField("key.\(name)") }
        let d = try bytes(v, field: "key.\(name)")
        guard d.count == length else { throw PasskeyDecodeError.invalidField("key.\(name)") }
        return d
    }

    /// COSE の Integer 値。素の int、または coset の `{ inner: [16 bytes] }`（i128 リトルエンディアン）を扱う。
    static func coseInteger(_ v: MessagePackValue) -> Int64? {
        if let n = v.integerValue { return n }
        guard let inner = v["inner"], let b = try? inner.bytes(), b.count == 16 else { return nil }
        let bytes = [UInt8](b)
        var low: UInt64 = 0
        for i in (0..<8).reversed() { low = (low << 8) | UInt64(bytes[i]) }
        let high = bytes[8..<16]
        let value = Int64(bitPattern: low)
        if high.allSatisfy({ $0 == 0 }) && value >= 0 { return value }
        if high.allSatisfy({ $0 == 0xff }) && value < 0 { return value }
        return nil  // Int64 に収まらない
    }

    private static func describe(_ v: MessagePackValue?) -> String {
        switch v {
        case .string(let s)?: s
        case let v? where v.integerValue != nil: String(v.integerValue!)
        case nil: "nil"
        default: "?"
        }
    }

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0
    }
}
