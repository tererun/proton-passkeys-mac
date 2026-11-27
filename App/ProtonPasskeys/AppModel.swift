import AppKit
import AuthenticationServices
import Foundation
import Observation
import ProtonPasskeysCore

@MainActor
@Observable
final class AppModel {
    enum Status: Equatable {
        case idle
        case syncing
        case failed(message: String, needsLogin: Bool)
    }

    static let intervalChoices = [0, 5, 15, 30, 60, 120]  // 0 = 自動同期しない

    private(set) var status: Status = .idle
    private(set) var lastSync: Date?
    private(set) var lastReport: SyncReport?
    private(set) var passkeys: [PasskeyMetadata] = []
    private(set) var otpCount = 0
    /// 確認コードの設定先を選ぶための Login 一覧（非秘密）
    private(set) var catalog: [LoginSummary] = []
    private(set) var vaults: [PassVault] = []

    var passCLIPath: String {
        didSet { UserDefaults.standard.set(passCLIPath, forKey: Keys.passCLIPath) }
    }
    var syncIntervalMinutes: Int {
        didSet {
            UserDefaults.standard.set(syncIntervalMinutes, forKey: Keys.syncInterval)
            scheduleTimer()
        }
    }
    /// 確認コード（TOTP）も同期して自動入力に使うか
    var syncOneTimeCodes: Bool {
        didSet {
            UserDefaults.standard.set(syncOneTimeCodes, forKey: Keys.syncOTP)
            Task { await syncNow() }
        }
    }
    var sharedSettings: SharedSettings {
        didSet {
            guard sharedSettings != oldValue else { return }
            do {
                try settingsStore.save(sharedSettings)
            } catch {
                Log.sync.error("設定の保存に失敗: \(String(describing: error), privacy: .public)")
            }
        }
    }

    private let config = AppConfig.fromMainBundle()
    private let settingsStore: SharedSettingsStore
    private let keychain: PasskeyKeychain
    private let otpKeychain: OTPKeychain
    private var timerTask: Task<Void, Never>?
    private var setupWindows = OTPSetupWindows()

    private enum Keys {
        static let passCLIPath = "passCLIPath"
        static let syncInterval = "syncIntervalMinutes"
        static let syncOTP = "syncOneTimeCodes"
    }

    init() {
        settingsStore = SharedSettingsStore(config: config)
        keychain = PasskeyKeychain(config: config)
        otpKeychain = OTPKeychain(config: config)
        let defaults = UserDefaults.standard
        passCLIPath = defaults.string(forKey: Keys.passCLIPath) ?? ""
        syncIntervalMinutes = defaults.object(forKey: Keys.syncInterval) as? Int ?? 30
        syncOneTimeCodes = defaults.object(forKey: Keys.syncOTP) as? Bool ?? true
        sharedSettings = settingsStore.load()
        passkeys = (try? keychain.allMetadata()) ?? []
        otpCount = (try? otpKeychain.allMetadata().count) ?? 0

        if config.keychainAccessGroup.isEmpty {
            status = .failed(message: "Info.plist に PPKeychainAccessGroup がありません（ビルド設定を確認）", needsLogin: false)
        }
        scheduleTimer()
        Task { await syncNow() }  // 起動時同期
    }

    var resolvedPassCLI: URL? {
        PassCLIClient.resolveExecutable(configuredPath: passCLIPath)
    }

    var isSyncing: Bool { status == .syncing }

    func makeCLI() throws -> PassCLIClient {
        guard let exe = resolvedPassCLI else { throw PassCLIError.notFound }
        return PassCLIClient(executableURL: exe)
    }

    func syncNow() async {
        guard status != .syncing else { return }
        let cli: PassCLIClient
        do {
            cli = try makeCLI()
        } catch {
            status = .failed(message: PassCLIError.notFound.localizedDescription, needsLogin: false)
            return
        }
        status = .syncing
        let engine = SyncEngine(cli: cli, store: keychain, otpStore: otpKeychain,
                                registrar: SystemCredentialIdentityRegistrar(), includeOTP: syncOneTimeCodes)
        do {
            let report = try await Task.detached(priority: .userInitiated) { try await engine.sync() }.value
            lastReport = report
            lastSync = Date()
            passkeys = report.current
            otpCount = report.currentOTP.count
            catalog = report.catalog
            vaults = report.vaults
            status = .idle
            Log.sync.info("sync done: passkey +\(report.added) ~\(report.updated) -\(report.removed) otp +\(report.otpCounts.added) ~\(report.otpCounts.updated) -\(report.otpCounts.removed) skip=\(report.skipped.count)")
        } catch let e as PassCLIError {
            Log.sync.error("sync failed: \(e.localizedDescription, privacy: .public)")
            if case .notLoggedIn = e {
                status = .failed(message: e.localizedDescription, needsLogin: true)
            } else {
                status = .failed(message: e.localizedDescription, needsLogin: false)
            }
        } catch {
            Log.sync.error("sync failed: \(String(describing: error), privacy: .public)")
            status = .failed(message: String(describing: error), needsLogin: false)
        }
    }

    private func scheduleTimer() {
        timerTask?.cancel()
        let minutes = syncIntervalMinutes
        guard minutes > 0 else { return }
        timerTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(minutes * 60))
                guard !Task.isCancelled else { return }
                await self?.syncNow()
            }
        }
    }

    // MARK: - otpauth:// の受け取り（「確認コードを設定するアプリ」）

    func handleIncomingURLs(_ urls: [URL]) {
        for url in urls where url.scheme?.lowercased() == "otpauth" {
            let raw = url.absoluteString
            do {
                let otp = try OTPAuthURI(parsing: raw)
                Log.sync.info("otpauth を受信: \(otp.description, privacy: .public)")
                setupWindows.present(OTPSetupModel(uri: raw, otp: otp, app: self))
            } catch {
                let alert = NSAlert()
                alert.messageText = "確認コードを設定できません"
                alert.informativeText = (error as? OTPError)?.description ?? "otpauth URL を解釈できませんでした。"
                NSApp.activate()
                alert.runModal()
            }
        }
    }

    func closeSetupWindow(_ model: OTPSetupModel) {
        setupWindows.close(model)
    }

    // MARK: - flags 設定

    func setOverride(rpID: String, flags: UInt8?) {
        let key = rpID.trimmingCharacters(in: .whitespaces).lowercased()
        guard !key.isEmpty else { return }
        var s = sharedSettings
        s.rpFlagOverrides[key] = flags
        sharedSettings = s
    }

    func openProviderSettings() {
        ASSettingsHelper.openCredentialProviderAppSettings { error in
            if let error { Log.sync.error("設定を開けません: \(String(describing: error), privacy: .public)") }
        }
    }

    func openVerificationCodeSettings() {
        if #available(macOS 15.0, *) {
            ASSettingsHelper.openVerificationCodeAppSettings { error in
                if let error { Log.sync.error("設定を開けません: \(String(describing: error), privacy: .public)") }
            }
        }
    }
}
