import Foundation

/// 必要な型だけを扱う MessagePack の値。
public enum MessagePackValue: Equatable, Sendable {
    case null
    case bool(Bool)
    /// negative fixint / int8〜64
    case int(Int64)
    /// positive fixint / uint8〜64
    case uint(UInt64)
    case string(String)
    case binary(Data)
    case array([MessagePackValue])
    /// キー順を保持する（重複キーもそのまま保持）
    case map([MessagePackPair])
}

public struct MessagePackPair: Equatable, Sendable {
    public var key: MessagePackValue
    public var value: MessagePackValue

    public init(_ key: MessagePackValue, _ value: MessagePackValue) {
        self.key = key
        self.value = value
    }
}

public enum MessagePackError: Error, Equatable, CustomStringConvertible {
    case unexpectedEnd
    case unsupportedType(UInt8)
    case invalidUTF8
    case trailingBytes(Int)
    case depthExceeded
    case lengthTooLarge
    case typeMismatch(expected: String)

    public var description: String {
        switch self {
        case .unexpectedEnd: "MessagePack: 予期しない終端"
        case .unsupportedType(let b): String(format: "MessagePack: 未対応の型 0x%02x", b)
        case .invalidUTF8: "MessagePack: 不正な UTF-8 文字列"
        case .trailingBytes(let n): "MessagePack: 末尾に \(n) バイトの余り"
        case .depthExceeded: "MessagePack: ネストが深すぎる"
        case .lengthTooLarge: "MessagePack: 長さが残りバイト数を超える"
        case .typeMismatch(let expected): "MessagePack: 型不一致（期待: \(expected)）"
        }
    }
}

// MARK: - Accessors

extension MessagePackValue {
    public var isNull: Bool { if case .null = self { true } else { false } }

    public var stringValue: String? {
        if case .string(let s) = self { s } else { nil }
    }

    public var arrayValue: [MessagePackValue]? {
        if case .array(let a) = self { a } else { nil }
    }

    public var mapValue: [MessagePackPair]? {
        if case .map(let m) = self { m } else { nil }
    }

    /// int / uint を Int64 に正規化（範囲外は nil）
    public var integerValue: Int64? {
        switch self {
        case .int(let v): v
        case .uint(let v): v <= UInt64(Int64.max) ? Int64(v) : nil
        default: nil
        }
    }

    /// 文字列キーで map を引く（最初に一致したもの）
    public subscript(key: String) -> MessagePackValue? {
        guard case .map(let pairs) = self else { return nil }
        return pairs.first { $0.key == .string(key) }?.value
    }

    /// bin、または「バイト列を uint の配列で表したもの」（rmp-serde の Vec<u8> 既定表現）を Data にする。
    public func bytes() throws -> Data {
        switch self {
        case .binary(let d):
            return d
        case .array(let elements):
            var out = Data(capacity: elements.count)
            for e in elements {
                guard let v = e.integerValue, (0...255).contains(v) else {
                    throw MessagePackError.typeMismatch(expected: "byte (0...255)")
                }
                out.append(UInt8(v))
            }
            return out
        default:
            throw MessagePackError.typeMismatch(expected: "bin または uint 配列")
        }
    }
}

// MARK: - Decoder

public enum MessagePackDecoder {
    public static let maxDepth = 64

    /// `data` 全体が 1 つの値であることを要求してデコードする。
    public static func decode(_ data: Data) throws -> MessagePackValue {
        try data.withUnsafeBytes { raw in
            var reader = Reader(buffer: raw)
            let value = try reader.readValue(depth: 0)
            if reader.remaining > 0 { throw MessagePackError.trailingBytes(reader.remaining) }
            return value
        }
    }

    private struct Reader {
        let buffer: UnsafeRawBufferPointer
        var pos = 0

        var remaining: Int { buffer.count - pos }

        mutating func readByte() throws -> UInt8 {
            guard pos < buffer.count else { throw MessagePackError.unexpectedEnd }
            defer { pos += 1 }
            return buffer[pos]
        }

        mutating func readBigEndian<T: FixedWidthInteger>(_: T.Type) throws -> T {
            let size = MemoryLayout<T>.size
            guard remaining >= size else { throw MessagePackError.unexpectedEnd }
            var v: T = 0
            for i in 0..<size { v = (v << 8) | T(buffer[pos + i]) }
            pos += size
            return v
        }

        mutating func readBytes(_ count: Int) throws -> Data {
            guard count >= 0, remaining >= count else { throw MessagePackError.unexpectedEnd }
            defer { pos += count }
            return Data(buffer[pos..<(pos + count)])
        }

        mutating func readString(_ count: Int) throws -> MessagePackValue {
            let d = try readBytes(count)
            guard let s = String(data: d, encoding: .utf8) else { throw MessagePackError.invalidUTF8 }
            return .string(s)
        }

        mutating func readArray(_ count: Int, depth: Int) throws -> MessagePackValue {
            // 各要素は最低 1 バイトなので、残りより多い要素数は不正
            guard count <= remaining else { throw MessagePackError.lengthTooLarge }
            var items: [MessagePackValue] = []
            items.reserveCapacity(count)
            for _ in 0..<count { items.append(try readValue(depth: depth + 1)) }
            return .array(items)
        }

        mutating func readMap(_ count: Int, depth: Int) throws -> MessagePackValue {
            guard count <= remaining / 2 else { throw MessagePackError.lengthTooLarge }
            var pairs: [MessagePackPair] = []
            pairs.reserveCapacity(count)
            for _ in 0..<count {
                let k = try readValue(depth: depth + 1)
                let v = try readValue(depth: depth + 1)
                pairs.append(MessagePackPair(k, v))
            }
            return .map(pairs)
        }

        mutating func readValue(depth: Int) throws -> MessagePackValue {
            guard depth < MessagePackDecoder.maxDepth else { throw MessagePackError.depthExceeded }
            let b = try readByte()
            switch b {
            case 0x00...0x7f: return .uint(UInt64(b))
            case 0x80...0x8f: return try readMap(Int(b & 0x0f), depth: depth)
            case 0x90...0x9f: return try readArray(Int(b & 0x0f), depth: depth)
            case 0xa0...0xbf: return try readString(Int(b & 0x1f))
            case 0xc0: return .null
            case 0xc2: return .bool(false)
            case 0xc3: return .bool(true)
            case 0xc4: return .binary(try readBytes(Int(try readBigEndian(UInt8.self))))
            case 0xc5: return .binary(try readBytes(Int(try readBigEndian(UInt16.self))))
            case 0xc6: return .binary(try readBytes(Int(try readBigEndian(UInt32.self))))
            case 0xcc: return .uint(UInt64(try readBigEndian(UInt8.self)))
            case 0xcd: return .uint(UInt64(try readBigEndian(UInt16.self)))
            case 0xce: return .uint(UInt64(try readBigEndian(UInt32.self)))
            case 0xcf: return .uint(try readBigEndian(UInt64.self))
            case 0xd0: return .int(Int64(Int8(bitPattern: try readBigEndian(UInt8.self))))
            case 0xd1: return .int(Int64(Int16(bitPattern: try readBigEndian(UInt16.self))))
            case 0xd2: return .int(Int64(Int32(bitPattern: try readBigEndian(UInt32.self))))
            case 0xd3: return .int(Int64(bitPattern: try readBigEndian(UInt64.self)))
            case 0xd9: return try readString(Int(try readBigEndian(UInt8.self)))
            case 0xda: return try readString(Int(try readBigEndian(UInt16.self)))
            case 0xdb: return try readString(Int(try readBigEndian(UInt32.self)))
            case 0xdc: return try readArray(Int(try readBigEndian(UInt16.self)), depth: depth)
            case 0xdd: return try readArray(Int(try readBigEndian(UInt32.self)), depth: depth)
            case 0xde: return try readMap(Int(try readBigEndian(UInt16.self)), depth: depth)
            case 0xdf: return try readMap(Int(try readBigEndian(UInt32.self)), depth: depth)
            case 0xe0...0xff: return .int(Int64(Int8(bitPattern: b)))
            default: throw MessagePackError.unsupportedType(b)
            }
        }
    }
}
