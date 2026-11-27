import Foundation
import Testing
@testable import ProtonPasskeysCore

@Suite struct MessagePackTests {
    func decode(_ bytes: [UInt8]) throws -> MessagePackValue {
        try MessagePackDecoder.decode(Data(bytes))
    }

    @Test func scalars() throws {
        #expect(try decode([0xc0]) == .null)
        #expect(try decode([0xc2]) == .bool(false))
        #expect(try decode([0xc3]) == .bool(true))
        #expect(try decode([0x00]) == .uint(0))
        #expect(try decode([0x7f]) == .uint(127))
        #expect(try decode([0xff]) == .int(-1))
        #expect(try decode([0xe0]) == .int(-32))
    }

    @Test func unsignedIntegers() throws {
        #expect(try decode([0xcc, 0xff]) == .uint(255))
        #expect(try decode([0xcd, 0x01, 0x00]) == .uint(256))
        #expect(try decode([0xce, 0x00, 0x01, 0x00, 0x00]) == .uint(65536))
        #expect(try decode([0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]) == .uint(UInt64.max))
        #expect(try decode([0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).integerValue == nil)
    }

    @Test func signedIntegers() throws {
        #expect(try decode([0xd0, 0x80]) == .int(-128))
        #expect(try decode([0xd1, 0xff, 0x00]) == .int(-256))
        #expect(try decode([0xd2, 0xff, 0xff, 0xff, 0xfe]) == .int(-2))
        #expect(try decode([0xd3, 0x80, 0, 0, 0, 0, 0, 0, 0]) == .int(Int64.min))
        #expect(try decode([0xd0, 0x05]).integerValue == 5)
    }

    @Test func strings() throws {
        #expect(try decode([0xa3, 0x61, 0x62, 0x63]) == .string("abc"))
        #expect(try decode([0xd9, 0x02, 0x68, 0x69]) == .string("hi"))
        #expect(try decode([0xda, 0x00, 0x01, 0x7a]) == .string("z"))
        #expect(try decode([0xdb, 0x00, 0x00, 0x00, 0x00]) == .string(""))
        let utf8: [UInt8] = [0xa6] + Array("日本".utf8)
        #expect(try decode(utf8) == .string("日本"))
        #expect(throws: MessagePackError.invalidUTF8) { try decode([0xa1, 0xff]) }
    }

    @Test func binary() throws {
        #expect(try decode([0xc4, 0x02, 0xde, 0xad]) == .binary(Data([0xde, 0xad])))
        #expect(try decode([0xc5, 0x00, 0x01, 0x42]) == .binary(Data([0x42])))
        #expect(try decode([0xc6, 0x00, 0x00, 0x00, 0x00]) == .binary(Data()))
    }

    @Test func arraysAndMaps() throws {
        #expect(try decode([0x92, 0x01, 0xa1, 0x78]) == .array([.uint(1), .string("x")]))
        #expect(try decode([0xdc, 0x00, 0x01, 0xc0]) == .array([.null]))
        #expect(try decode([0xdd, 0x00, 0x00, 0x00, 0x00]) == .array([]))

        let m = try decode([0x82, 0xa1, 0x61, 0x01, 0xa1, 0x62, 0x92, 0xc2, 0xc3])
        #expect(m["a"] == .uint(1))
        #expect(m["b"] == .array([.bool(false), .bool(true)]))
        #expect(m["missing"] == nil)
        #expect(try decode([0xde, 0x00, 0x01, 0x01, 0x02]) == .map([MessagePackPair(.uint(1), .uint(2))]))
        #expect(try decode([0xdf, 0x00, 0x00, 0x00, 0x00]) == .map([]))
    }

    @Test func nestedRoundTrip() throws {
        let value = mpMap([
            "outer": .array([mpMap(["inner": .array([.int(-1), .uint(300), .binary(Data([1, 2]))])])]),
            "s": .string(String(repeating: "x", count: 300)),
            "big": .array(Array(repeating: .uint(200), count: 600)),
        ])
        #expect(try MessagePackDecoder.decode(TestMsgPack.encode(value)) == value)
    }

    @Test func bytesAsArray() throws {
        // fixint と 0xcc uint8 の混在（rmp-serde の Vec<u8>）
        let v = try decode([0x94, 0x00, 0x7f, 0xcc, 0x80, 0xcc, 0xff])
        #expect(try v.bytes() == Data([0x00, 0x7f, 0x80, 0xff]))
        #expect(try MessagePackValue.binary(Data([9])).bytes() == Data([9]))
        #expect(throws: MessagePackError.self) { try decode([0x91, 0xcd, 0x01, 0x00]).bytes() }  // 256
        #expect(throws: MessagePackError.self) { try decode([0x91, 0xff]).bytes() }  // -1
        #expect(throws: MessagePackError.self) { try MessagePackValue.string("x").bytes() }
    }

    @Test func errors() {
        #expect(throws: MessagePackError.unsupportedType(0xc1)) { try decode([0xc1]) }
        #expect(throws: MessagePackError.unsupportedType(0xca)) { try decode([0xca, 0, 0, 0, 0]) }  // float32
        #expect(throws: MessagePackError.unsupportedType(0xd4)) { try decode([0xd4, 0, 0]) }  // fixext
        #expect(throws: MessagePackError.unexpectedEnd) { try decode([]) }
        #expect(throws: MessagePackError.unexpectedEnd) { try decode([0xa5, 0x61]) }
        #expect(throws: MessagePackError.unexpectedEnd) { try decode([0xcd, 0x01]) }
        #expect(throws: MessagePackError.trailingBytes(1)) { try decode([0x01, 0x02]) }
        #expect(throws: MessagePackError.lengthTooLarge) { try decode([0xdd, 0xff, 0xff, 0xff, 0xff]) }
        #expect(throws: MessagePackError.depthExceeded) {
            try decode(Array(repeating: 0x91, count: 100) + [0xc0])
        }
    }
}
