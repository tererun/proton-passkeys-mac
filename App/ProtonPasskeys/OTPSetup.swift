import AppKit
import ProtonPasskeysCore
import SwiftUI

/// otpauth:// を受け取ったときに、Proton Pass のどの Login アイテムに確認コードを設定するか選ばせる。
@MainActor
@Observable
final class OTPSetupModel: Identifiable {
    enum Mode: String, CaseIterable, Identifiable {
        case existing = "既存のアイテムに追加"
        case new = "新しいアイテムを作成"
        var id: String { rawValue }
    }

    enum Phase: Equatable {
        case editing
        case saving
        case done(String)
        case failed(String)
    }

    let id = UUID()
    /// 秘密情報（otpauth URI そのもの）。表示・ログに出さない
    private let uri: String
    let otp: OTPAuthURI
    unowned let app: AppModel

    var mode: Mode = .existing
    var query = ""
    var selectedID: LoginSummary.ID?
    var newTitle: String
    var newUsername: String
    var newURL = ""
    var newVaultShareID: String?
    var phase: Phase = .editing
    /// 既存アイテムに追加するときの欄の名前
    var fieldName: String

    init(uri: String, otp: OTPAuthURI, app: AppModel) {
        self.uri = uri
        self.otp = otp
        self.app = app
        newTitle = otp.issuer ?? otp.accountName ?? ""
        newUsername = otp.accountName ?? ""
        newVaultShareID = app.vaults.first?.shareID
        fieldName = otp.issuer ?? "確認コード"
        if app.catalog.isEmpty {
            Task { [weak self] in
                await app.syncNow()
                self?.newVaultShareID = self?.newVaultShareID ?? app.vaults.first?.shareID
                self?.preselect()
            }
        } else {
            preselect()
        }
    }

    /// 発行元・アカウント名との一致度で並べた候補
    var candidates: [LoginSummary] {
        let q = query.trimmingCharacters(in: .whitespaces)
        var scored: [(item: LoginSummary, score: Int)] = []
        for item in app.catalog {
            let s = score(item)
            if q.isEmpty {
                // 検索していないときは関連のあるものだけ
                if s > 0 { scored.append((item, s)) }
            } else if Self.matches(item, query: q) {
                scored.append((item, s))
            }
        }
        scored.sort { a, b in
            if a.score != b.score { return a.score > b.score }
            return a.item.title.localizedCaseInsensitiveCompare(b.item.title) == .orderedAscending
        }
        return scored.prefix(30).map { $0.item }
    }

    private static func matches(_ item: LoginSummary, query q: String) -> Bool {
        if item.title.localizedCaseInsensitiveContains(q) { return true }
        if item.username.localizedCaseInsensitiveContains(q) { return true }
        if item.email.localizedCaseInsensitiveContains(q) { return true }
        return item.urls.contains { $0.localizedCaseInsensitiveContains(q) }
    }

    var selected: LoginSummary? { app.catalog.first { $0.id == selectedID } }

    var canSave: Bool {
        switch mode {
        case .existing: selected != nil
        case .new: !newTitle.trimmingCharacters(in: .whitespaces).isEmpty && newVaultShareID != nil
        }
    }

    private func score(_ item: LoginSummary) -> Int {
        var s = 0
        let issuer = (otp.issuer ?? "").lowercased().replacingOccurrences(of: " ", with: "")
        let account = (otp.accountName ?? "").lowercased()
        if !issuer.isEmpty {
            if item.urls.contains(where: { (DomainUtil.host(from: $0) ?? "").replacingOccurrences(of: "-", with: "").contains(issuer) }) { s += 3 }
            if item.title.lowercased().replacingOccurrences(of: " ", with: "").contains(issuer) { s += 2 }
        }
        if !account.isEmpty {
            if item.username.lowercased() == account || item.email.lowercased() == account { s += 2 }
            if item.title.lowercased().contains(account) { s += 1 }
        }
        return s
    }

    private func preselect() {
        guard selectedID == nil else { return }
        if let best = candidates.first, score(best) >= 3 {
            selectedID = best.id
        } else if candidates.isEmpty {
            mode = .new
        }
    }

    func save() {
        phase = .saving
        let fieldName = self.fieldName
        let mode = self.mode
        let uri = self.uri
        let target = selected
        let title = newTitle.trimmingCharacters(in: .whitespaces)
        let username = newUsername.trimmingCharacters(in: .whitespaces)
        let url = newURL.trimmingCharacters(in: .whitespaces)
        let shareID = newVaultShareID
        Task {
            do {
                let cli = try app.makeCLI()
                switch mode {
                case .existing:
                    guard let target else { return }
                    let used = try await cli.addTOTPField(shareID: target.shareID, itemID: target.itemID,
                                                          preferredName: fieldName, totpURI: uri)
                    phase = .done("「\(target.title)」に確認コード欄「\(used)」を追加しました。")
                case .new:
                    guard let shareID else { return }
                    let urls = url.isEmpty ? [] : [url.contains("://") ? url : "https://\(url)"]
                    try await cli.createLogin(shareID: shareID, title: title, username: username, urls: urls, totpURI: uri)
                    phase = .done("「\(title)」を作成して確認コードを設定しました。")
                }
                await app.syncNow()
            } catch {
                phase = .failed((error as? LocalizedError)?.errorDescription ?? String(describing: error))
            }
        }
    }
}

/// 設定ウィンドウの管理（LSUIElement アプリなので AppKit で直接出す）
@MainActor
struct OTPSetupWindows {
    private final class Delegate: NSObject, NSWindowDelegate {
        let onClose: () -> Void
        init(onClose: @escaping () -> Void) { self.onClose = onClose }
        func windowWillClose(_ notification: Notification) { onClose() }
    }

    private var windows: [UUID: (NSWindow, Delegate)] = [:]

    mutating func present(_ model: OTPSetupModel) {
        let controller = NSHostingController(rootView: OTPSetupView(model: model))
        let window = NSWindow(contentViewController: controller)
        window.title = "確認コードの設定"
        window.styleMask = [.titled, .closable]
        window.isReleasedWhenClosed = false
        let id = model.id
        let app = model.app
        let delegate = Delegate { [weak app, weak model] in
            guard let app, let model else { return }
            app.closeSetupWindow(model)
        }
        window.delegate = delegate
        windows[id] = (window, delegate)
        window.center()
        NSApp.activate()
        window.makeKeyAndOrderFront(nil)
    }

    mutating func close(_ model: OTPSetupModel) {
        guard let (window, _) = windows.removeValue(forKey: model.id) else { return }
        window.delegate = nil
        window.close()
    }
}

struct OTPSetupView: View {
    @Bindable var model: OTPSetupModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            Divider()
            switch model.phase {
            case .done(let message):
                Label(message, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                HStack { Spacer(); Button("閉じる") { model.app.closeSetupWindow(model) }.keyboardShortcut(.defaultAction) }
            default:
                editor
            }
        }
        .padding(18)
        .frame(width: 480)
        .frame(minHeight: 420, alignment: .top)
    }

    private var header: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                Text(model.otp.issuer ?? "確認コード").font(.title3.bold())
                if let account = model.otp.accountName { Text(account).foregroundStyle(.secondary) }
                Text("\(model.otp.algorithm.rawValue) · \(model.otp.digits) 桁 · \(model.otp.period) 秒")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            TimelineView(.periodic(from: .now, by: 1)) { context in
                VStack(alignment: .trailing) {
                    Text(model.otp.code(at: context.date)).font(.system(.title2, design: .monospaced))
                    Text("あと \(model.otp.secondsRemaining(at: context.date)) 秒").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder private var editor: some View {
        Picker("", selection: $model.mode) {
            ForEach(OTPSetupModel.Mode.allCases) { Text($0.rawValue).tag($0) }
        }
        .pickerStyle(.segmented)
        .labelsHidden()

        switch model.mode {
        case .existing: existingPicker
        case .new: newForm
        }

        if case .failed(let message) = model.phase {
            Text(message).font(.caption).foregroundStyle(.red).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }

        HStack {
            if model.app.isSyncing { ProgressView().controlSize(.small); Text("同期中…").font(.caption) }
            Spacer()
            Button("キャンセル") { model.app.closeSetupWindow(model) }.keyboardShortcut(.cancelAction)
            Button("Proton Pass に保存") { model.save() }
                .keyboardShortcut(.defaultAction)
                .disabled(!model.canSave || model.phase == .saving)
        }
    }

    private var existingPicker: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextField("アイテムを検索", text: $model.query).textFieldStyle(.roundedBorder)
            List(model.candidates, selection: $model.selectedID) { item in
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Text(item.title)
                        if item.hasTOTP { Image(systemName: "number.square").foregroundStyle(.orange).help("確認コード設定済み") }
                    }
                    Text([item.username.isEmpty ? item.email : item.username,
                          item.urls.first.flatMap(DomainUtil.host(from:)) ?? "",
                          item.vaultName].filter { !$0.isEmpty }.joined(separator: " · "))
                        .font(.caption).foregroundStyle(.secondary)
                }
                .tag(item.id)
            }
            .frame(minHeight: 200)
            HStack {
                Text("欄の名前")
                TextField("確認コード", text: $model.fieldName).textFieldStyle(.roundedBorder)
            }
            Text(existingNote).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if model.candidates.isEmpty {
                Text(model.app.catalog.isEmpty ? "アイテム一覧を読み込み中です…" : "一致するアイテムがありません。検索するか、新しいアイテムを作成してください。")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private var existingNote: String {
        var note = "既存のアイテムには「カスタムの確認コード欄」として追加します（pass-cli では標準の確認コード欄を変更できないため）。既存の確認コードは上書きしません。"
        if model.selected?.hasTOTP == true {
            note += "\nこのアイテムにはすでに確認コードがあります。"
        }
        return note
    }

    private var newForm: some View {
        Form {
            TextField("タイトル", text: $model.newTitle)
            TextField("ユーザー名", text: $model.newUsername)
            TextField("URL（任意。自動入力の候補に使います）", text: $model.newURL)
            Picker("保管庫", selection: $model.newVaultShareID) {
                ForEach(model.app.vaults, id: \.shareID) { Text($0.name).tag(Optional($0.shareID)) }
            }
        }
        .formStyle(.grouped)
    }
}
