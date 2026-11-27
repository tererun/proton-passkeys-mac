import Foundation
import Testing
@testable import ProtonPasskeysCore

@Suite struct OTPTests {
    // RFC 6238 Appendix B
    static let sha1Secret = Data("12345678901234567890".utf8)
    static let sha256Secret = Data("12345678901234567890123456789012".utf8)
    static let sha512Secret = Data("1234567890123456789012345678901234567890123456789012345678901234".utf8)

    @Test(arguments: [
        (59.0, "94287082", "46119246", "90693936"),
        (1111111109.0, "07081804", "68084774", "25091201"),
        (1111111111.0, "14050471", "67062674", "99943326"),
        (1234567890.0, "89005924", "91819424", "93441116"),
        (2000000000.0, "69279037", "90698825", "38618901"),
        (20000000000.0, "65353130", "77737706", "47863826"),
    ])
    func rfc6238Vectors(time: Double, sha1: String, sha256: String, sha512: String) {
        let date = Date(timeIntervalSince1970: time)
        #expect(OTPAuthURI(secret: Self.sha1Secret, algorithm: .sha1, digits: 8).code(at: date) == sha1)
        #expect(OTPAuthURI(secret: Self.sha256Secret, algorithm: .sha256, digits: 8).code(at: date) == sha256)
        #expect(OTPAuthURI(secret: Self.sha512Secret, algorithm: .sha512, digits: 8).code(at: date) == sha512)
    }

    @Test func parsesFullURI() throws {
        let secret = Base32.encode(Self.sha1Secret)
        let o = try OTPAuthURI(parsing: "otpauth://totp/ACME%20Co:john.doe@example.com?secret=\(secret)&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30")
        #expect(o.secret == Self.sha1Secret)
        #expect(o.issuer == "ACME Co")
        #expect(o.accountName == "john.doe@example.com")
        #expect(o.algorithm == .sha1 && o.digits == 6 && o.period == 30)
        #expect(o.displayLabel == "ACME Co (john.doe@example.com)")
        #expect(o.code(at: Date(timeIntervalSince1970: 59)) == "287082")
        #expect(!o.description.contains(secret))
    }

    @Test func parsesMinimalAndLowercase() throws {
        let o = try OTPAuthURI(parsing: "otpauth://totp/alice?secret=jbswy3dpehpk3pxp")
        #expect(o.issuer == nil)
        #expect(o.accountName == "alice")
        #expect(o.digits == 6 && o.period == 30 && o.algorithm == .sha1)
        let label = try OTPAuthURI(parsing: "otpauth://totp/GitHub:bob?secret=JBSWY3DPEHPK3PXP")
        #expect(label.issuer == "GitHub")
    }

    @Test func rawSecretWithoutURI() throws {
        let o = try OTPAuthURI(parsing: "JBSW Y3DP EHPK 3PXP")
        #expect(o.secret == Base32.decode("JBSWY3DPEHPK3PXP"))
    }

    @Test func rejectsInvalid() {
        #expect(throws: OTPError.unsupportedType("hotp")) { try OTPAuthURI(parsing: "otpauth://hotp/x?secret=JBSWY3DP&counter=1") }
        #expect(throws: OTPError.missingSecret) { try OTPAuthURI(parsing: "otpauth://totp/x?issuer=a") }
        #expect(throws: OTPError.invalidSecret) { try OTPAuthURI(parsing: "otpauth://totp/x?secret=!!!") }
        #expect(throws: OTPError.invalidParameter("digits")) { try OTPAuthURI(parsing: "otpauth://totp/x?secret=JBSWY3DP&digits=12") }
        #expect(throws: OTPError.invalidParameter("algorithm")) { try OTPAuthURI(parsing: "otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5") }
    }

    @Test func base32RoundTrip() {
        for n in 0..<40 {
            let d = Data((0..<n).map { UInt8(($0 * 37 + 11) & 0xff) })
            #expect(Base32.decode(Base32.encode(d)) == d)
        }
        #expect(Base32.encode(Data("foobar".utf8)) == "MZXW6YTBOI")
    }

    @Test func secondsRemaining() {
        let o = OTPAuthURI(secret: Data([1]), period: 30)
        #expect(o.secondsRemaining(at: Date(timeIntervalSince1970: 59)) == 1)
        #expect(o.secondsRemaining(at: Date(timeIntervalSince1970: 60)) == 30)
    }

    @Test func domainMatching() {
        let m = OTPMetadata(shareID: "S", itemID: "I", itemTitle: "GitHub", issuer: "GitHub", accountName: "a",
                            domains: ["github.com"], secretDigest: "x")
        #expect(m.matches(serviceIdentifier: "https://github.com/login"))
        #expect(m.matches(serviceIdentifier: "github.com"))
        #expect(m.matches(serviceIdentifier: "https://www.github.com"))
        #expect(m.matches(serviceIdentifier: "gist.github.com"))
        #expect(!m.matches(serviceIdentifier: "notgithub.com"))
        #expect(!m.matches(serviceIdentifier: "example.com"))
        #expect(m.displayLabel == "GitHub (a)")
        #expect(DomainUtil.host(from: "https://WWW.Example.com:8443/x") == "example.com")
    }
}
