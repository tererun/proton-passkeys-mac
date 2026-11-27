import CryptoKit
import Foundation

extension Data {
    /// 可能な範囲でゼロクリアしてから空にする（コピー済みの領域までは消せない点に注意）。
    public mutating func wipe() {
        guard !isEmpty else { return }
        resetBytes(in: startIndex..<endIndex)
        removeAll()
    }

    public var base64URLEncodedString: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public init?(base64URLEncoded s: String) {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let pad = (4 - b.count % 4) % 4
        b += String(repeating: "=", count: pad)
        self.init(base64Encoded: b)
    }

    /// ログ用の識別子。credential ID そのものではなく SHA-256 の先頭 8 バイトを出す。
    public var redactedID: String {
        SHA256.hash(data: self).prefix(8).map { String(format: "%02x", $0) }.joined()
    }
}

extension Array where Element == UInt8 {
    public mutating func wipe() {
        for i in indices { self[i] = 0 }
        removeAll()
    }
}
