import AuthenticationServices
import LocalAuthentication
import ProtonPasskeysCore
import SwiftUI

/// AutoFill Credential Provider Extension。
/// - パスキーの assertion
/// - 確認コード（TOTP）の自動入力（macOS 15+）
///
/// pass-cli は呼ばず、親アプリが共有 Keychain に入れたデータだけを使う。
/// どちらも Touch ID（またはログインパスワード）を通してから秘密値を読む。
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let config = AppConfig.fromMainBundle()
    private lazy var keychain = PasskeyKeychain(config: config)
    private lazy var otpKeychain = OTPKeychain(config: config)
    private lazy var settingsStore = SharedSettingsStore(config: config)
    private let model = ProviderViewModel()

    override func loadView() {
        let root = ProviderRootView(
            model: model,
            onSelect: { [weak self] entry in self?.select(entry) },
            onCancel: { [weak self] in self?.cancel(.userCanceled) }
        )
        let host = NSHostingView(rootView: root)
        host.frame = NSRect(x: 0, y: 0, width: 420, height: 360)
        view = host
        preferredContentSize = host.frame.size
    }

    // MARK: - パスキー: 一覧から選ばせる

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier],
                                        requestParameters: ASPasskeyCredentialRequestParameters) {
        let rpID = requestParameters.relyingPartyIdentifier
        let allowed = Set(requestParameters.allowedCredentials)
        let candidates: [PasskeyMetadata]
        do {
            candidates = try keychain.allMetadata().filter {
                $0.rpID.caseInsensitiveCompare(rpID) == .orderedSame
                    && (allowed.isEmpty || allowed.contains($0.credentialID))
            }
        } catch {
            Log.provider.error("Keychain 一覧失敗: \(String(describing: error), privacy: .public)")
            model.screen = .message("パスキーを読み込めませんでした。親アプリで同期し直してください。")
            return
        }
        Log.provider.info("list rp=\(rpID, privacy: .public) candidates=\(candidates.count)")
        passkeyRequest = PasskeyRequest(rpID: rpID, clientDataHash: requestParameters.clientDataHash)
        if candidates.isEmpty {
            model.screen = .message("\(rpID) のパスキーは Proton Pass にありません。")
        } else {
            model.screen = .list(heading: "\(rpID) にサインインするパスキーを選択",
                                 entries: candidates.map(ProviderEntry.passkey), searchable: false)
        }
    }

    // MARK: - 確認コード: 一覧から選ばせる（macOS 15+）

    @available(macOS 15.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let all: [OTPMetadata]
        do {
            all = try otpKeychain.allMetadata()
        } catch {
            Log.provider.error("Keychain 一覧失敗(OTP): \(String(describing: error), privacy: .public)")
            model.screen = .message("確認コードを読み込めませんでした。親アプリで同期し直してください。")
            return
        }
        let ids = serviceIdentifiers.map(\.identifier)
        let matched = all.filter { m in ids.contains { m.matches(serviceIdentifier: $0) } }
        let others = all.filter { !matched.contains($0) }
            .sorted { $0.displayLabel.localizedCaseInsensitiveCompare($1.displayLabel) == .orderedAscending }
        Log.provider.info("otp list services=\(ids.count) matched=\(matched.count) total=\(all.count)")
        if all.isEmpty {
            model.screen = .message("確認コードがありません。親アプリで同期してください。")
        } else {
            let site = ids.first.flatMap(DomainUtil.host(from:))
            model.screen = .list(heading: site.map { "\($0) の確認コードを選択" } ?? "確認コードを選択",
                                 entries: (matched + others).map(ProviderEntry.otp), searchable: all.count > 6)
        }
    }

    // MARK: - QuickType 等から identity 指定で来た場合

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        // UV（Touch ID）が必須なので必ず UI 経由にする
        cancel(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        if #available(macOS 15.0, *), let req = credentialRequest as? ASOneTimeCodeCredentialRequest {
            guard let identity = req.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
                  let rid = identity.recordIdentifier,
                  let meta = (try? otpKeychain.allMetadata())?.first(where: { $0.recordIdentifier == rid }) else {
                cancel(.credentialIdentityNotFound)
                return
            }
            select(.otp(meta))
            return
        }

        guard let req = credentialRequest as? ASPasskeyCredentialRequest,
              let identity = req.credentialIdentity as? ASPasskeyCredentialIdentity else {
            cancel(.credentialIdentityNotFound)
            return
        }
        let meta = (try? keychain.allMetadata())?.first { $0.credentialID == identity.credentialID }
        guard let meta else {
            Log.provider.error("identity に対応する鍵がない cid=\(identity.credentialID.redactedID, privacy: .public)")
            cancel(.credentialIdentityNotFound)
            return
        }
        passkeyRequest = PasskeyRequest(rpID: identity.relyingPartyIdentifier, clientDataHash: req.clientDataHash)
        select(.passkey(meta))
    }

    // MARK: - 非対応の要求

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        model.screen = .message("新しいパスキーの登録には対応していません。Proton Pass のブラウザ拡張で作成してください。")
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.screen = .message("パスワードの自動入力には対応していません。")
    }

    // MARK: - 選択後: Touch ID → 秘密値を読む → 完了

    private struct PasskeyRequest {
        let rpID: String
        let clientDataHash: Data
    }

    private var passkeyRequest: PasskeyRequest?

    private func select(_ entry: ProviderEntry) {
        switch entry {
        case .passkey(let meta):
            guard let request = passkeyRequest else {
                cancel(.failed)
                return
            }
            guard meta.rpID.caseInsensitiveCompare(request.rpID) == .orderedSame else {
                Log.provider.error("RP 不一致 req=\(request.rpID, privacy: .public) key=\(meta.rpID, privacy: .public)")
                cancel(.credentialIdentityNotFound)
                return
            }
            model.screen = .authenticating(meta.userName)
            Task { await authenticateAndSign(meta, request: request) }
        case .otp(let meta):
            guard #available(macOS 15.0, *) else {
                cancel(.failed)
                return
            }
            model.screen = .authenticating(meta.displayLabel)
            Task { await authenticateAndProvideCode(meta) }
        }
    }

    private func authenticate(reason: String) async -> LAContext? {
        let context = LAContext()
        context.localizedCancelTitle = "キャンセル"
        do {
            _ = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            return context
        } catch {
            Log.provider.info("UV 失敗/キャンセル: \(String(describing: error), privacy: .public)")
            cancel(.userCanceled)
            return nil
        }
    }

    private func authenticateAndSign(_ meta: PasskeyMetadata, request: PasskeyRequest) async {
        guard let context = await authenticate(reason: "\(meta.rpID) にサインイン") else { return }
        do {
            var d = try keychain.privateKey(credentialID: meta.credentialID, context: context)
            defer { d.wipe() }
            let flags = settingsStore.load().flags(forRP: meta.rpID)
            let payload = try PasskeyAssertion.make(rpID: meta.rpID, privateKey: d,
                                                    clientDataHash: request.clientDataHash, flags: flags)
            let credential = ASPasskeyAssertionCredential(
                userHandle: meta.userHandle,
                relyingParty: meta.rpID,
                signature: payload.signature,
                clientDataHash: request.clientDataHash,
                authenticatorData: payload.authenticatorData,
                credentialID: meta.credentialID
            )
            Log.provider.info("assertion rp=\(meta.rpID, privacy: .public) cid=\(meta.credentialID.redactedID, privacy: .public) flags=\(flags)")
            extensionContext.completeAssertionRequest(using: credential, completionHandler: nil)
        } catch let e as KeychainError where e.isUserCanceled {
            cancel(.userCanceled)
        } catch {
            Log.provider.error("assertion 失敗: \(String(describing: error), privacy: .public)")
            cancel(.failed)
        }
    }

    @available(macOS 15.0, *)
    private func authenticateAndProvideCode(_ meta: OTPMetadata) async {
        guard let context = await authenticate(reason: "\(meta.displayLabel) の確認コードを入力") else { return }
        do {
            var raw = try otpKeychain.uri(recordIdentifier: meta.recordIdentifier, context: context)
            defer { raw.wipe() }
            let otp = try OTPAuthURI(parsing: String(decoding: raw, as: UTF8.self))
            Log.provider.info("otp provided record=\(meta.recordIdentifier.sha256Prefix, privacy: .public)")
            extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: otp.code()),
                                                        completionHandler: nil)
        } catch let e as KeychainError where e.isUserCanceled {
            cancel(.userCanceled)
        } catch {
            Log.provider.error("確認コード失敗: \(String(describing: error), privacy: .public)")
            cancel(.failed)
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: ASExtensionError(code))
    }
}

private extension String {
    var sha256Prefix: String { Data(utf8).redactedID }
}

// MARK: - UI

enum ProviderEntry: Identifiable, Hashable {
    case passkey(PasskeyMetadata)
    case otp(OTPMetadata)

    var id: String {
        switch self {
        case .passkey(let m): "pk:" + m.keychainAccount
        case .otp(let m): "otp:" + m.recordIdentifier
        }
    }

    var title: String {
        switch self {
        case .passkey(let m): m.userName.isEmpty ? m.userDisplayName : m.userName
        case .otp(let m): m.displayLabel
        }
    }

    var subtitle: String {
        switch self {
        case .passkey(let m): m.itemTitle
        case .otp(let m): ([m.itemTitle] + m.domains.prefix(2)).filter { !$0.isEmpty }.joined(separator: " · ")
        }
    }

    var systemImage: String {
        switch self {
        case .passkey: "key.fill"
        case .otp: "number.square"
        }
    }
}

@MainActor
@Observable
final class ProviderViewModel {
    enum Screen {
        case loading
        case list(heading: String, entries: [ProviderEntry], searchable: Bool)
        case authenticating(String)
        case message(String)
    }

    var screen: Screen = .loading
    var query = ""
}

struct ProviderRootView: View {
    @Bindable var model: ProviderViewModel
    let onSelect: (ProviderEntry) -> Void
    let onCancel: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Proton Passkeys", systemImage: "person.badge.key").font(.headline)
            content
            Spacer(minLength: 0)
            HStack {
                Spacer()
                Button("キャンセル", role: .cancel, action: onCancel).keyboardShortcut(.cancelAction)
            }
        }
        .padding(16)
        .frame(minWidth: 380, minHeight: 280)
    }

    @ViewBuilder private var content: some View {
        switch model.screen {
        case .loading:
            ProgressView()
        case .list(let heading, let entries, let searchable):
            Text(heading).font(.subheadline)
            if searchable {
                TextField("検索", text: $model.query).textFieldStyle(.roundedBorder)
            }
            ScrollView {
                VStack(spacing: 6) {
                    ForEach(filtered(entries)) { entry in
                        Button { onSelect(entry) } label: {
                            HStack {
                                Image(systemName: entry.systemImage)
                                VStack(alignment: .leading) {
                                    Text(entry.title)
                                    if !entry.subtitle.isEmpty {
                                        Text(entry.subtitle).font(.caption).foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                            }
                            .padding(8)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.bordered)
                    }
                }
            }
        case .authenticating(let name):
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("\(name) で認証中…")
            }
        case .message(let text):
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func filtered(_ entries: [ProviderEntry]) -> [ProviderEntry] {
        let q = model.query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return entries }
        return entries.filter { $0.title.localizedCaseInsensitiveContains(q) || $0.subtitle.localizedCaseInsensitiveContains(q) }
    }
}
