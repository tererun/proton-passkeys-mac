import AppKit
import ProtonPasskeysCore
import SwiftUI

struct SettingsView: View {
    @Bindable var model: AppModel

    var body: some View {
        TabView {
            GeneralSettingsView(model: model)
                .tabItem { Label("一般", systemImage: "gearshape") }
            FlagsSettingsView(model: model)
                .tabItem { Label("flags", systemImage: "flag") }
        }
        .frame(width: 520, height: 360)
        .onAppear { NSApp.activate() }
    }
}

private struct GeneralSettingsView: View {
    @Bindable var model: AppModel

    var body: some View {
        Form {
            Section("pass-cli") {
                HStack {
                    TextField("パス（空欄なら自動検出）", text: $model.passCLIPath)
                    Button("参照…", action: choose)
                }
                LabeledContent("使用するパス") {
                    Text(model.resolvedPassCLI?.path ?? "見つかりません")
                        .foregroundStyle(model.resolvedPassCLI == nil ? .red : .secondary)
                        .textSelection(.enabled)
                }
            }
            Section("同期") {
                Picker("自動同期の間隔", selection: $model.syncIntervalMinutes) {
                    ForEach(AppModel.intervalChoices, id: \.self) { m in
                        Text(m == 0 ? "しない" : "\(m) 分").tag(m)
                    }
                }
                Text("起動時とメニューの「今すぐ同期」でも同期します。")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("確認コード") {
                Toggle("確認コード（TOTP）も同期して自動入力に使う", isOn: $model.syncOneTimeCodes)
                Text("オフにすると、この Mac の Keychain から確認コードを削除します。自動入力には macOS 15 以降が必要です。")
                    .font(.caption).foregroundStyle(.secondary)
                if #available(macOS 15.0, *) {
                    Button("「確認コードを設定するアプリ」の設定を開く") { model.openVerificationCodeSettings() }
                }
            }
        }
        .formStyle(.grouped)
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        if panel.runModal() == .OK, let url = panel.url {
            model.passCLIPath = url.path
        }
    }
}

private enum FlagsChoice: UInt8, CaseIterable, Identifiable {
    case synced = 0x1D
    case deviceBound = 0x05
    var id: UInt8 { rawValue }
    var label: String {
        switch self {
        case .synced: "同期型 0x1D（UP|UV|BE|BS）"
        case .deviceBound: "デバイス固定 0x05（UP|UV）"
        }
    }
}

private struct FlagsSettingsView: View {
    @Bindable var model: AppModel
    @State private var newRP = ""
    @State private var newChoice = FlagsChoice.deviceBound

    var body: some View {
        Form {
            Section {
                Picker("既定の flags", selection: Binding(
                    get: { FlagsChoice(rawValue: model.sharedSettings.defaultFlags) ?? .synced },
                    set: { model.sharedSettings.defaultFlags = $0.rawValue }
                )) {
                    ForEach(FlagsChoice.allCases) { Text($0.label).tag($0) }
                }
            } footer: {
                Text("RP は登録時から BE（Backup Eligible）が変わると拒否することがあります。ログインに失敗する RP は下で個別に切り替えてください。")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Section("RP ごとの上書き") {
                ForEach(model.sharedSettings.rpFlagOverrides.keys.sorted(), id: \.self) { rp in
                    HStack {
                        Text(rp)
                        Spacer()
                        Picker("", selection: Binding(
                            get: { FlagsChoice(rawValue: model.sharedSettings.rpFlagOverrides[rp] ?? 0x1D) ?? .synced },
                            set: { model.setOverride(rpID: rp, flags: $0.rawValue) }
                        )) {
                            ForEach(FlagsChoice.allCases) { Text($0.label).tag($0) }
                        }
                        .labelsHidden()
                        .frame(width: 230)
                        Button(role: .destructive) {
                            model.setOverride(rpID: rp, flags: nil)
                        } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless)
                    }
                }
                HStack {
                    TextField("RP ID（例: login.microsoft.com）", text: $newRP)
                    Picker("", selection: $newChoice) {
                        ForEach(FlagsChoice.allCases) { Text($0.label).tag($0) }
                    }
                    .labelsHidden()
                    .frame(width: 230)
                    Button("追加") {
                        model.setOverride(rpID: newRP, flags: newChoice.rawValue)
                        newRP = ""
                    }
                    .disabled(newRP.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
        .formStyle(.grouped)
    }
}
