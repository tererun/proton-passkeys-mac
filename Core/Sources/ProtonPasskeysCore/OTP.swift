import CryptoKit
import Foundation

public enum OTPError: Error, Equatable, CustomStringConvertible {
    case invalidURI
    case unsupportedType(String)
    case missingSecret
    case invalidSecret
    case invalidParameter(String)

    public var description: String {
        switch self {
        case .invalidURI: "otpauth URI の形式が不正"
        case .unsupportedType(let t): "未対応の OTP 種別: \(t)（TOTP のみ対応）"
        case .missingSecret: "secret がありません"
        case .invalidSecret: "secret が Base32 として不正"
        case .invalidParameter(let p): "パラメータが不正: \(p)"
        }
    }
}

/// `otpauth://totp/Issuer:account?secret=…&issuer=…&algorithm=SHA1&digits=6&period=30`
///
/// `secret` は秘密情報。`description` には出さない。
public struct OTPAuthURI: Sendable, Equatable {
    public enum Algorithm: String, Sendable, CaseIterable {
        case sha1 = "SHA1"
        case sha256 = "SHA256"
        case sha512 = "SHA512"
    }

    public var secret: Data
    public var issuer: String?
    public var accountName: String?
    public var algorithm: Algorithm
    public var digits: Int
    public var period: Int

    public init(secret: Data, issuer: String? = nil, accountName: String? = nil,
                algorithm: Algorithm = .sha1, digits: Int = 6, period: Int = 30) {
        self.secret = secret
        self.issuer = issuer
        self.accountName = accountName
        self.algorithm = algorithm
        self.digits = digits
        self.period = period
    }

    /// otpauth URI をパースする。`otpauth://` で始まらない文字列は Base32 の secret のみとみなす。
    public init(parsing raw: String) throws {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.lowercased().hasPrefix("otpauth://") else {
            guard let s = Base32.decode(text), !s.isEmpty else { throw OTPError.invalidSecret }
            self.init(secret: s)
            return
        }
        guard let comps = URLComponents(string: text) else { throw OTPError.invalidURI }
        let type = (comps.host ?? "").lowercased()
        guard type == "totp" else { throw OTPError.unsupportedType(type) }

        var query: [String: String] = [:]
        for item in comps.queryItems ?? [] {
            query[item.name.lowercased()] = item.value ?? ""
        }
        guard let secretText = query["secret"], !secretText.isEmpty else { throw OTPError.missingSecret }
        guard let secret = Base32.decode(secretText), !secret.isEmpty else { throw OTPError.invalidSecret }

        // ラベル: "Issuer:account" または "account"
        var label = comps.path
        if label.hasPrefix("/") { label.removeFirst() }
        label = label.removingPercentEncoding ?? label
        var labelIssuer: String?
        var account: String? = label.isEmpty ? nil : label
        if let colon = label.firstIndex(of: ":") {
            labelIssuer = String(label[..<colon]).trimmingCharacters(in: .whitespaces)
            account = String(label[label.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        }
        let issuerParam = query["issuer"].flatMap { $0.isEmpty ? nil : $0 }

        let algorithm: Algorithm
        if let a = query["algorithm"], !a.isEmpty {
            guard let parsed = Algorithm(rawValue: a.uppercased()) else { throw OTPError.invalidParameter("algorithm") }
            algorithm = parsed
        } else {
            algorithm = .sha1
        }
        let digits = try query["digits"].map { v -> Int in
            guard let n = Int(v), (6...8).contains(n) else { throw OTPError.invalidParameter("digits") }
            return n
        } ?? 6
        let period = try query["period"].map { v -> Int in
            guard let n = Int(v), (1...3600).contains(n) else { throw OTPError.invalidParameter("period") }
            return n
        } ?? 30

        self.init(secret: secret, issuer: issuerParam ?? labelIssuer, accountName: account,
                  algorithm: algorithm, digits: digits, period: period)
    }

    /// 表示用ラベル（例: "GitHub (alice)"）
    public var displayLabel: String {
        switch (issuer, accountName) {
        case let (i?, a?) where !i.isEmpty && !a.isEmpty: "\(i) (\(a))"
        case let (i?, _) where !i.isEmpty: i
        case let (_, a?) where !a.isEmpty: a
        default: "確認コード"
        }
    }

    /// RFC 6238 TOTP
    public func code(at date: Date = Date()) -> String {
        let counter = UInt64(max(0, date.timeIntervalSince1970) / Double(period))
        return Self.hotp(secret: secret, counter: counter, digits: digits, algorithm: algorithm)
    }

    public func secondsRemaining(at date: Date = Date()) -> Int {
        let t = Int(max(0, date.timeIntervalSince1970))
        return period - (t % period)
    }

    /// RFC 4226 HOTP
    static func hotp(secret: Data, counter: UInt64, digits: Int, algorithm: Algorithm) -> String {
        let key = SymmetricKey(data: secret)
        let message = withUnsafeBytes(of: counter.bigEndian) { Data($0) }
        let mac: Data = switch algorithm {
        case .sha1: Data(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        case .sha256: Data(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case .sha512: Data(HMAC<SHA512>.authenticationCode(for: message, using: key))
        }
        let bytes = [UInt8](mac)
        let offset = Int(bytes[bytes.count - 1] & 0x0f)
        let binary = (UInt32(bytes[offset] & 0x7f) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
        var modulus: UInt32 = 1
        for _ in 0..<digits { modulus *= 10 }
        let value = binary % modulus
        let s = String(value)
        return String(repeating: "0", count: max(0, digits - s.count)) + s
    }
}

extension OTPAuthURI: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String {
        "OTPAuthURI(\(displayLabel), \(algorithm.rawValue), \(digits) digits, \(period)s)"
    }
    public var debugDescription: String { description }
}

/// RFC 4648 Base32（大文字小文字・空白・パディングを許容）
public enum Base32 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    public static func decode(_ string: String) -> Data? {
        var lookup = [Character: UInt8]()
        for (i, c) in alphabet.enumerated() { lookup[c] = UInt8(i) }
        var buffer: UInt32 = 0
        var bits = 0
        var out = Data()
        for ch in string.uppercased() {
            if ch == "=" || ch == " " || ch == "-" { continue }
            guard let v = lookup[ch] else { return nil }
            buffer = (buffer << 5) | UInt32(v)
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8((buffer >> UInt32(bits)) & 0xff))
            }
        }
        return out
    }

    public static func encode(_ data: Data) -> String {
        var out = ""
        var buffer: UInt32 = 0
        var bits = 0
        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                out.append(alphabet[Int((buffer >> UInt32(bits)) & 0x1f)])
            }
        }
        if bits > 0 { out.append(alphabet[Int((buffer << UInt32(5 - bits)) & 0x1f)]) }
        return out
    }
}

/// Keychain の属性に保存する、確認コードの非秘密メタデータ
public struct OTPMetadata: Codable, Equatable, Hashable, Sendable, Identifiable {
    /// "shareID:itemID"（標準欄）または "shareID:itemID#欄の名前"（カスタム欄）。
    /// ASOneTimeCodeCredentialIdentity の recordIdentifier にも使う
    public var recordIdentifier: String
    public var shareID: String
    public var itemID: String
    /// カスタムの TOTP 欄の名前（標準欄なら nil）
    public var fieldName: String?
    public var itemTitle: String
    public var issuer: String?
    public var accountName: String?
    /// 自動入力の候補に出すドメイン（Login の urls のホスト）
    public var domains: [String]
    /// totp_uri の SHA-256（変更検知用。secret そのものではない）
    public var secretDigest: String

    public var id: String { recordIdentifier }
    public var keychainAccount: String { recordIdentifier }

    public var displayLabel: String {
        let name = (issuer?.isEmpty == false ? issuer : nil) ?? itemTitle
        var label = name
        if let a = accountName, !a.isEmpty { label += " (\(a))" }
        if let f = fieldName, !f.isEmpty, f != name { label += " – \(f)" }
        return label
    }

    public init(shareID: String, itemID: String, fieldName: String? = nil, itemTitle: String, issuer: String?,
                accountName: String?, domains: [String], secretDigest: String) {
        let base = "\(shareID):\(itemID)"
        self.recordIdentifier = fieldName.map { "\(base)#\($0.precomposedStringWithCanonicalMapping)" } ?? base
        self.shareID = shareID
        self.itemID = itemID
        self.fieldName = fieldName
        self.itemTitle = itemTitle
        self.issuer = issuer
        self.accountName = accountName
        self.domains = domains
        self.secretDigest = secretDigest
    }

    /// サービス識別子（URL またはドメイン）にマッチするか。サブドメインも一致とみなす。
    public func matches(serviceIdentifier: String) -> Bool {
        guard let host = DomainUtil.host(from: serviceIdentifier) else { return false }
        return domains.contains { d in host == d || host.hasSuffix("." + d) || d.hasSuffix("." + host) }
    }
}

public enum DomainUtil {
    /// "https://www.example.com/login" や "example.com" からホスト名（小文字、先頭の www. は除く）
    public static func host(from string: String) -> String? {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let withScheme = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard var host = URLComponents(string: withScheme)?.host?.lowercased(), !host.isEmpty else { return nil }
        if host.hasPrefix("www.") { host.removeFirst(4) }
        return host
    }
}

extension String {
    var sha256Hex: String {
        SHA256.hash(data: Data(utf8)).map { String(format: "%02x", $0) }.joined()
    }
}
