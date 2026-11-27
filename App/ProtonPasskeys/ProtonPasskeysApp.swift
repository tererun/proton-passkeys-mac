import ProtonPasskeysCore
import SwiftUI

/// otpauth:// の URL は AppDelegate 経由で受け取る（MenuBarExtra だけのアプリでは onOpenURL が届かないため）
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model = AppModel()

    func application(_ application: NSApplication, open urls: [URL]) {
        model.handleIncomingURLs(urls)
    }
}

@main
struct ProtonPasskeysApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    private var model: AppModel { appDelegate.model }

    var body: some Scene {
        MenuBarExtra {
            MenuContentView(model: model)
        } label: {
            Image(systemName: menuIcon)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView(model: model)
        }
    }

    private var menuIcon: String {
        switch model.status {
        case .idle: "person.badge.key"
        case .syncing: "arrow.triangle.2.circlepath"
        case .failed: "exclamationmark.triangle"
        }
    }
}

struct MenuContentView: View {
    @Bindable var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Proton Passkeys").font(.headline)
                Spacer()
                if model.isSyncing { ProgressView().controlSize(.small) }
            }

            statusSection

            if !model.passkeys.isEmpty {
                Divider()
                Text("パスキー（\(model.passkeys.count)）").font(.subheadline).foregroundStyle(.secondary)
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(model.passkeys) { p in
                            VStack(alignment: .leading, spacing: 1) {
                                Text(p.rpID).font(.callout)
                                Text(p.userName).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 180)
            }

            if model.otpCount > 0 {
                Divider()
                HStack {
                    Text("確認コード（\(model.otpCount)）").font(.subheadline).foregroundStyle(.secondary)
                    Spacer()
                    if #available(macOS 15.0, *) {
                        Button("設定先アプリにする…") { model.openVerificationCodeSettings() }
                            .font(.caption)
                            .help("「確認コードを設定するアプリ」を Proton Passkeys にすると、QR コードや otpauth リンクから Proton Pass に保存できます")
                    }
                }
            }

            if let skipped = model.lastReport?.skipped, !skipped.isEmpty {
                Divider()
                Text("取り込まなかった項目（\(skipped.count)）").font(.subheadline).foregroundStyle(.secondary)
                ForEach(skipped) { s in
                    Text("\(s.rpID)（\(s.itemTitle)）: \(s.reason)")
                        .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
            }

            Divider()
            HStack {
                Button("今すぐ同期") { Task { await model.syncNow() } }
                    .disabled(model.isSyncing)
                Spacer()
                SettingsLink { Text("設定…") }
                Button("終了") { NSApplication.shared.terminate(nil) }
            }
        }
        .padding(14)
        .frame(width: 340)
    }

    @ViewBuilder private var statusSection: some View {
        switch model.status {
        case .failed(let message, let needsLogin):
            VStack(alignment: .leading, spacing: 6) {
                Label("同期できませんでした", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                Text(message).font(.caption).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                if needsLogin {
                    Button("`pass-cli login` をコピー") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString("pass-cli login", forType: .string)
                    }
                }
            }
        default:
            VStack(alignment: .leading, spacing: 4) {
                if let date = model.lastSync {
                    Text("最終同期: \(date.formatted(date: .omitted, time: .shortened))").font(.caption)
                } else {
                    Text(model.isSyncing ? "同期中…" : "未同期").font(.caption)
                }
                if let r = model.lastReport {
                    Text("パスキー: 追加 \(r.added) / 更新 \(r.updated) / 削除 \(r.removed) / 変更なし \(r.unchanged)")
                        .font(.caption).foregroundStyle(.secondary)
                    if model.syncOneTimeCodes {
                        Text("確認コード: 追加 \(r.otpCounts.added) / 更新 \(r.otpCounts.updated) / 削除 \(r.otpCounts.removed) / 変更なし \(r.otpCounts.unchanged)")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    if r.identityStatus == .providerDisabled {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("「システム設定 → 一般 → 自動入力とパスワード」で Proton Passkeys を有効にしてください。")
                                .font(.caption).foregroundStyle(.orange)
                                .fixedSize(horizontal: false, vertical: true)
                            Button("設定を開く") { model.openProviderSettings() }
                        }
                    }
                }
            }
        }
    }
}
