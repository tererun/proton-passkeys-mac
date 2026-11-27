// ドライラン: pass-cli から全パスキーを読み、デコード・鍵ペア検証・ダミー署名検証まで行う。
// Keychain / ASCredentialIdentityStore には一切書き込まない。秘密値は出力しない。
//
//   swift run ppk-check [path/to/pass-cli]

import CryptoKit
import Foundation
import ProtonPasskeysCore

let configured = CommandLine.arguments.dropFirst().first { !$0.hasPrefix("--") }
guard let exe = PassCLIClient.resolveExecutable(configuredPath: configured) else {
    FileHandle.standardError.write(Data("pass-cli が見つかりません\n".utf8))
    exit(1)
}
let cli = PassCLIClient(executableURL: exe)

do {
    let vaults = try await cli.listVaults()
    print("pass-cli: \(exe.path) / vaults: \(vaults.count)")
    var ok = 0, ng = 0
    for vault in vaults {
        for item in try await cli.listLoginItems(shareID: vault.shareID) where !item.passkeys.isEmpty {
            for pk in item.passkeys {
                do {
                    var p = try PasskeyContentDecoder.decode(content: Data(pk.content))
                    defer { p.wipePrivateKey() }
                    let cdh = Data(SHA256.hash(data: Data("ppk-check".utf8)))
                    let a = try PasskeyAssertion.make(rpID: p.rpID, privateKey: p.privateKey, clientDataHash: cdh,
                                                      flags: AuthenticatorFlags.syncedPasskey)
                    let pub = try P256.Signing.PublicKey(x963Representation: Data([4]) + p.publicKeyX + p.publicKeyY)
                    let valid = pub.isValidSignature(try .init(derRepresentation: a.signature), for: a.authenticatorData + cdh)
                    let jsonRP = pk.rpID.map { $0 == p.rpID ? "一致" : "不一致(\($0))" } ?? "なし"
                    print("OK  rp=\(p.rpID) cid#=\(p.credentialID.redactedID) cnt=\(p.signCount.map(String.init) ?? "nil") hmac=\(p.hasHMACSecret) json.rp_id=\(jsonRP) sig=\(valid ? "valid" : "INVALID")")
                    ok += 1
                } catch {
                    print("NG  rp=\(pk.rpID ?? "?") reason=\(error)")
                    ng += 1
                }
            }
        }
    }
    print("合計: OK \(ok) / NG \(ng)")
} catch {
    FileHandle.standardError.write(Data("エラー: \(error.localizedDescription)\n".utf8))
    exit(1)
}

// `--otp`: 確認コードの自前計算が pass-cli の `item totp` と一致するかを照合する（コード自体は出力しない）
if CommandLine.arguments.contains("--otp") {
    do {
        var match = 0, mismatch = 0, checked = 0
        outer: for vault in try await cli.listVaults() {
            for item in try await cli.listLoginItems(shareID: vault.shareID) where !item.totpURI.isEmpty {
                guard checked < 5 else { break outer }
                checked += 1
                let otp = try OTPAuthURI(parsing: item.totpURI)
                let before = otp.code()
                let out = try await cli.run(["item", "totp", "--share-id", item.shareID, "--item-id", item.itemID, "--output", "json"])
                let after = otp.code()
                let text = String(decoding: out, as: UTF8.self)
                if text.contains(before) || text.contains(after) { match += 1 } else { mismatch += 1 }
            }
        }
        print("確認コード照合: 一致 \(match) / 不一致 \(mismatch)")
    } catch {
        print("確認コード照合エラー: \(error)")
    }
}
