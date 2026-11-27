import CryptoKit
import Foundation

/// WebAuthn authenticatorData の flags。
public enum AuthenticatorFlags {
    public static let userPresent: UInt8 = 0x01
    public static let userVerified: UInt8 = 0x04
    public static let backupEligible: UInt8 = 0x08
    public static let backupState: UInt8 = 0x10

    /// 同期型パスキー: UP | UV | BE | BS
    public static let syncedPasskey: UInt8 = 0x1D
    /// デバイス固定扱い: UP | UV
    public static let deviceBound: UInt8 = 0x05

    /// BS は BE なしでは立てられない。UP と UV は必須（常に Touch ID を通すため）。
    public static func isValid(_ flags: UInt8) -> Bool {
        let required = userPresent | userVerified
        let allowed = userPresent | userVerified | backupEligible | backupState
        guard flags & required == required, flags & ~allowed == 0 else { return false }
        if flags & backupState != 0 && flags & backupEligible == 0 { return false }
        return true
    }
}

public struct AssertionPayload: Sendable {
    public let authenticatorData: Data
    /// ASN.1 DER エンコードの ECDSA 署名
    public let signature: Data
}

public enum AssertionError: Error, Equatable, CustomStringConvertible {
    case invalidClientDataHash
    case invalidFlags(UInt8)
    case invalidPrivateKey

    public var description: String {
        switch self {
        case .invalidClientDataHash: "clientDataHash は 32 バイトである必要があります"
        case .invalidFlags(let f): String(format: "不正な flags 0x%02X", f)
        case .invalidPrivateKey: "秘密鍵が不正"
        }
    }
}

public enum PasskeyAssertion {
    /// rpIdHash(32) || flags(1) || signCount(4, big endian) = 37 バイト
    public static func authenticatorData(rpID: String, flags: UInt8, signCount: UInt32 = 0) -> Data {
        var data = Data(SHA256.hash(data: Data(rpID.utf8)))
        data.append(flags)
        withUnsafeBytes(of: signCount.bigEndian) { data.append(contentsOf: $0) }
        return data
    }

    /// assertion 署名を作る。signCount は常に 0（Proton 側と同期できないためローカルでは増やさない）。
    public static func make(rpID: String, privateKey d: Data, clientDataHash: Data, flags: UInt8) throws -> AssertionPayload {
        guard clientDataHash.count == 32 else { throw AssertionError.invalidClientDataHash }
        guard AuthenticatorFlags.isValid(flags) else { throw AssertionError.invalidFlags(flags) }
        let authData = authenticatorData(rpID: rpID, flags: flags, signCount: 0)
        let key: P256.Signing.PrivateKey
        do {
            key = try P256.Signing.PrivateKey(rawRepresentation: d)
        } catch {
            throw AssertionError.invalidPrivateKey
        }
        // CryptoKit が SHA-256 を取る
        let signature = try key.signature(for: authData + clientDataHash)
        return AssertionPayload(authenticatorData: authData, signature: signature.derRepresentation)
    }
}
