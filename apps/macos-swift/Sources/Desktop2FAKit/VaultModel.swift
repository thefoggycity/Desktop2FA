import AppKit
import Foundation
import Observation
import VaultFFI
import os

/// Reports how the stored key is protected (implemented by `KeychainSecurity`).
public protocol KeyPolicyReporting: Sendable {
    func storedRequiresBiometric(vaultId: String) throws -> Bool
}
extension KeychainSecurity: KeyPolicyReporting {}

/// Selective file import in progress (`stageImport` done, awaiting `commitImport`).
public struct ImportSession: Equatable, Sendable {
    public var fileName: String
    public var candidates: [ImportCandidate]
    public var selected: Set<UInt32>

    public var selectableCount: Int { candidates.filter { !$0.duplicate }.count }
}

public enum StageOutcome: Equatable, Sendable {
    case staged
    case needsPassword
    case wrongPassword
}

/// Main-actor state for all windows. Engine calls that can prompt (Touch ID,
/// keychain) or are slow (Argon2id) run on a background task; everything the
/// views read is updated back on the main actor. While locked, no codes or
/// other secret-derived data are held here.
@MainActor
@Observable
public final class VaultModel {
    public let config: AppConfig
    @ObservationIgnored public let engine: VaultEngine
    @ObservationIgnored let security: PlatformSecurity
    @ObservationIgnored let clock: @Sendable () -> Date
    @ObservationIgnored private var tickTask: Task<Void, Never>?
    @ObservationIgnored private var lastActivityNote: Date = .distantPast
    @ObservationIgnored private var pendingImportContent: String?
    @ObservationIgnored private var copiedResetTask: Task<Void, Never>?
    private static let log = Logger(subsystem: "local.desktop2fa.app", category: "model")

    public private(set) var status: VaultStatus = .uninitialized
    public private(set) var unlockMode: UnlockMode?
    /// Whether the vault has its (mandatory) vault passphrase. Vaults made by
    /// older builds may not; see `needsVaultPassphrase`.
    public private(set) var hasVaultPassphrase = false
    /// How the platform keystore isolates the key (warning when `.userSession`).
    public private(set) var keystoreIsolation: KeystoreIsolation = .perApp
    /// Throttle for wrong app passwords (unlock and export).
    public private(set) var appPasswordThrottle = AttemptThrottle()
    public private(set) var codes: [AccountCodeView] = []
    public private(set) var settings: VaultSettingsDto?
    public private(set) var biometricKind: BiometricKind = .none
    /// Whether the stored keychain key was saved with "require Touch ID" (nil = unknown).
    public private(set) var requireBiometric: Bool?
    /// Non-nil while a background operation runs (short description for the UI).
    public private(set) var busy: String?
    /// Account id whose code was just copied (for "Copied" feedback).
    public private(set) var copiedId: String?
    /// Incremented on every lock; sheets that show sensitive data close on change.
    public private(set) var lockGeneration = 0
    /// Last `unlock()` failed because the keychain item is missing.
    public private(set) var keychainKeyMissing = false
    /// No-prompt mode: an automatic unlock is running (the lock screen shows a
    /// spinner instead of the Unlock button, to avoid a flash of the button).
    public private(set) var autoUnlocking = false
    /// No-prompt mode: why the last automatic unlock failed (shown on the lock
    /// screen). Cleared by any successful unlock or a manual attempt.
    public private(set) var autoUnlockError: String?
    /// After a failed automatic unlock, no further automatic attempts are made
    /// until the user unlocks manually (prevents retry loops, e.g. re-showing a
    /// keychain dialog the user just denied).
    @ObservationIgnored private var autoUnlockSuppressed = false
    public private(set) var now: Date
    public var importSession: ImportSession?
    /// Error to show in an alert (set by the views' `report`).
    public var alertMessage: String?
    /// Set when the vault directory could not be prepared.
    public private(set) var startupError: String?

    public init(config: AppConfig, security: PlatformSecurity, clock: @escaping @Sendable () -> Date = { Date() }) {
        self.config = config
        self.security = security
        self.clock = clock
        self.now = clock()
        // The only constructor failure is an empty path, which vaultURL never is.
        self.engine = try! VaultEngine(vaultPath: config.vaultURL.path, security: security)
        do { try config.prepareVaultDirectory() } catch {
            startupError = "Could not create the vault folder at \(config.vaultDirectory.path)."
        }
        biometricKind = security.biometricAvailable()
        keystoreIsolation = security.keystoreIsolation()
        refreshStatus()
    }

    /// Unlocked, but the vault has no vault passphrase yet (made by an older
    /// build): the UI must have the user set one (or lock) before anything else.
    /// Codes are withheld meanwhile.
    public var needsVaultPassphrase: Bool { status == .unlocked && !hasVaultPassphrase }

    /// Unlocked and complete: codes and account actions are available.
    public var isReady: Bool { status == .unlocked && hasVaultPassphrase }

    /// Show the "any program can read the key" warning next to the keychain switch.
    public var showsKeystoreWarning: Bool { keystoreIsolation == .userSession }

    /// Whether the system-authentication choice can be offered.
    public var systemAuthAvailable: Bool { PlatformText.systemAuthAvailable(biometricKind) }

    /// Current choice, for the Settings switches (nil if uninitialized).
    public var unlockChoice: UnlockChoice? { unlockMode.map { UnlockChoice(mode: $0) } }

    #if DEBUG
    /// Debug snapshot harness only: pretend the keystore has this isolation.
    public func overrideKeystoreIsolationForSnapshot(_ value: KeystoreIsolation) { keystoreIsolation = value }
    /// Debug snapshot harness only: pretend there is / isn't system authentication.
    public func overrideSystemAuthForSnapshot(_ value: BiometricKind) { biometricKind = value; systemAuthOverride = value }
    @ObservationIgnored private var systemAuthOverride: BiometricKind?
    /// Debug snapshot harness only: put a test vault's key into this app's
    /// keystore (so the item belongs to this build).
    public func storeKeyForSnapshotTesting(vaultId: String, key: Data, requireBiometric: Bool) throws {
        try security.storeMasterKey(vaultId: vaultId, key: key, requireBiometric: requireBiometric)
    }
    #endif

    /// App wiring: production security adapter for `config`.
    /// `authenticator` replaces LocalAuthentication (debug harness only).
    /// `clock` replaces the wall clock (debug harness only).
    public static func makeDefault(config: AppConfig = .resolve(), authenticator: UserAuthenticator? = nil,
                                   clock: (@Sendable () -> Date)? = nil) -> VaultModel {
        let sec = authenticator.map { KeychainSecurity(service: config.keychainService, authenticator: $0) }
            ?? KeychainSecurity(service: config.keychainService)
        if let clock { return VaultModel(config: config, security: sec, clock: clock) }
        return VaultModel(config: config, security: sec)
    }

    var nowUnix: UInt64 { UInt64(max(0, clock().timeIntervalSince1970)) }

    // MARK: - Ticking / status

    /// 1 Hz tick aligned to wall-clock seconds: refresh codes and enforce auto-lock.
    public func startTicking() {
        guard tickTask == nil else { return }
        tickTask = Task { [weak self] in
            while !Task.isCancelled {
                let t = Date().timeIntervalSince1970
                let wait = (t.rounded(.down) + 1.02) - t
                try? await Task.sleep(for: .seconds(wait))
                self?.tick()
            }
        }
    }

    public func stopTicking() {
        tickTask?.cancel()
        tickTask = nil
    }

    public func tick() {
        now = clock()
        if status == .unlocked {
            if engine.lockIfIdle(nowUnix: nowUnix) {
                Self.log.info("auto-locked after inactivity")
                didLock()
            } else {
                refreshCodes()
            }
        } else if engine.status() != status {
            refreshStatus()
        }
    }

    public func refreshStatus() {
        status = engine.status()
        unlockMode = engine.unlockMode()
        hasVaultPassphrase = engine.hasVaultPassphrase()
        biometricKind = security.biometricAvailable()
        #if DEBUG
        if let systemAuthOverride { biometricKind = systemAuthOverride }
        #endif
        if status == .unlocked {
            settings = try? engine.getSettings()
            refreshCodes()
        } else {
            clearSensitive()
        }
        refreshKeyPolicy()
    }

    public func refreshCodes() {
        guard isReady else { codes = []; return }
        do {
            codes = try engine.listCodes(nowUnix: nowUnix, query: nil)
        } catch VaultError.Locked {
            didLock()
        } catch {
            codes = []
        }
    }

    private func refreshKeyPolicy() {
        guard unlockMode == .keystore, let vid = engine.vaultId(), let reporter = security as? KeyPolicyReporting else {
            requireBiometric = nil
            return
        }
        Task {
            let value = await Task.detached { try? reporter.storedRequiresBiometric(vaultId: vid) }.value
            self.requireBiometric = value
        }
    }

    // MARK: - Locking

    public func lock() {
        engine.lock()
        didLock()
    }

    private func didLock() {
        status = engine.status()
        clearSensitive()
        lockGeneration += 1
    }

    private func clearSensitive() {
        codes = []
        settings = nil
        importSession = nil
        pendingImportContent = nil
        copiedId = nil
    }

    /// Sleep / screen lock / user switch: lock if the vault's lockOnSleep is on.
    public func systemWillSleepOrLock() {
        guard status == .unlocked else { return }
        if settings?.lockOnSleep ?? true {
            Self.log.info("locking on sleep / screen lock")
            lock()
        }
    }

    /// Call on user interaction (throttled) to postpone auto-lock.
    public func noteActivity() {
        guard status == .unlocked else { return }
        let n = clock()
        guard n.timeIntervalSince(lastActivityNote) >= 2 else { return }
        lastActivityNote = n
        engine.noteActivity(nowUnix: nowUnix)
    }

    // MARK: - Background helper

    private func background<T: Sendable>(_ label: String, _ work: @escaping @Sendable () throws -> T) async throws -> T {
        busy = label
        defer { busy = nil }
        return try await Task.detached(priority: .userInitiated) { try work() }.value
    }

    // MARK: - Setup / unlock

    /// First-run setup. `vaultPassphrase` is mandatory; `appPassword` is used
    /// only when the choice is keychain + app password.
    public func setup(vaultPassphrase: String, choice: UnlockChoice, appPassword: String? = nil) async throws {
        guard !vaultPassphrase.isEmpty else { throw AppError("Enter a vault passphrase.") }
        let mode = choice.mode
        if mode == .keystore && !systemAuthAvailable {
            throw AppError("\(PlatformText.systemAuthName(biometricKind)) is not available on this \(PlatformText.computer).")
        }
        let ap = mode == .keystoreAppPassword ? appPassword : nil
        if mode == .keystoreAppPassword && (ap ?? "").isEmpty { throw AppError("Enter an app password.") }
        try config.prepareVaultDirectory()
        let engine = self.engine
        try await background("Creating vault…") {
            try engine.initialize(mode: mode, vaultPassphrase: vaultPassphrase, appPassword: ap, requireBiometric: false)
        }
        appPasswordThrottle.reset()
        refreshStatus()
    }

    /// Touch ID / login password via the keychain adapter (no prompt at all in
    /// no-prompt mode; the engine decides). Only a successful unlock re-arms
    /// the automatic unlock after an earlier automatic failure.
    public func unlockWithSystem() async throws {
        guard busy == nil else { return }
        autoUnlockError = nil  // the caller shows this attempt's error itself
        try await systemUnlock()
    }

    private func systemUnlock() async throws {
        let engine = self.engine
        if unlockMode == .keystoreAppPassword { throw VaultError.AppPasswordRequired }
        let label = unlockMode == .keystoreNoPrompt ? "Unlocking…" : "Waiting for authentication…"
        do {
            try await background(label) {
                try engine.unlock(promptReason: "unlock your two-factor codes")
            }
            keychainKeyMissing = false
        } catch VaultError.Security(source: .NotFound) {
            keychainKeyMissing = true
            refreshStatus()
            throw VaultError.Security(source: .NotFound)
        }
        autoUnlockSuppressed = false
        autoUnlockError = nil
        engine.noteActivity(nowUnix: nowUnix)
        refreshStatus()
    }

    /// Call when the app launches or a window / the menu bar panel is shown.
    /// In no-prompt mode, unlocks without user interaction; otherwise does
    /// nothing. Never retries on its own after a failure (see
    /// `autoUnlockSuppressed`), and never runs concurrently with another
    /// operation. Returns true if it unlocked.
    @discardableResult
    public func autoUnlockOnShow() async -> Bool {
        refreshStatusIfChanged()
        guard status == .locked, unlockMode == .keystoreNoPrompt, startupError == nil,
              busy == nil, !autoUnlocking, !autoUnlockSuppressed else { return false }
        autoUnlocking = true
        defer { autoUnlocking = false }
        do {
            try await systemUnlock()
            Self.log.info("unlocked automatically (no-prompt mode)")
            return status == .unlocked
        } catch VaultError.Locked {
            return false  // lock() (sleep, ⌘L) won the race: not a failure, try again on the next show
        } catch {
            autoUnlockSuppressed = true
            autoUnlockError = ErrorText.message(for: error)
                ?? "Unlocking was cancelled. Click Unlock to try again."
            Self.log.error("automatic unlock failed: \(String(describing: type(of: error)), privacy: .public)")
            return false
        }
    }

    /// Fire-and-forget form of `autoUnlockOnShow()` for view callbacks.
    public func requestAutoUnlock() {
        guard status != .unlocked, unlockMode == .keystoreNoPrompt else { return }
        Task { await autoUnlockOnShow() }
    }

    private func refreshStatusIfChanged() {
        if engine.status() != status || engine.unlockMode() != unlockMode { refreshStatus() }
    }

    /// Seconds to wait before another app-password attempt (0 = now).
    public func appPasswordWait() -> TimeInterval { appPasswordThrottle.remaining(now: clock()) }

    private func checkThrottle() throws {
        let wait = appPasswordWait()
        if wait > 0 {
            throw AppError("Too many wrong attempts. Try again in \(Int(wait.rounded(.up))) seconds.")
        }
    }

    /// App-password mode: the engine reads the key without a system prompt
    /// and checks the password before anything is decrypted for the UI.
    /// Wrong passwords are throttled (see `AttemptThrottle`).
    public func unlockWithAppPassword(_ password: String) async throws {
        guard !password.isEmpty else { throw AppError("Enter your app password.") }
        guard busy == nil else { return }
        try checkThrottle()
        let engine = self.engine
        do {
            try await background("Checking app password…") { try engine.unlockWithAppPassword(appPassword: password) }
            keychainKeyMissing = false
        } catch VaultError.WrongAppPassword {
            appPasswordThrottle.recordFailure(now: clock())
            throw VaultError.WrongAppPassword
        } catch VaultError.Security(source: .NotFound) {
            keychainKeyMissing = true
            refreshStatus()
            throw VaultError.Security(source: .NotFound)
        }
        appPasswordThrottle.reset()
        engine.noteActivity(nowUnix: nowUnix)
        refreshStatus()
    }

    /// The vault passphrase; works in every mode. `rebindKeychain` re-saves
    /// the key in the keychain (keychain modes only): the repair path when the
    /// keychain item is missing.
    public func unlockWithPassphrase(_ passphrase: String, rebindKeychain: Bool = false) async throws {
        guard !passphrase.isEmpty else { throw AppError("Enter your vault passphrase.") }
        let engine = self.engine
        try await background("Checking passphrase…") {
            try engine.unlockWithVaultPassphrase(passphrase: passphrase, rebindOsKeystore: rebindKeychain)
        }
        appPasswordThrottle.reset()
        if rebindKeychain { keychainKeyMissing = false }
        autoUnlockSuppressed = false
        autoUnlockError = nil
        engine.noteActivity(nowUnix: nowUnix)
        refreshStatus()
    }

    // MARK: - Codes

    /// Copies via the engine (code computed in Rust, written concealed).
    public func copy(_ accountId: String) throws {
        guard isReady else { throw needsVaultPassphrase ? AppError("Set a vault passphrase first.") : VaultError.Locked }
        try engine.copyCode(accountId: accountId, nowUnix: nowUnix)
        copiedId = accountId
        refreshCodes()  // HOTP counter advanced
        copiedResetTask?.cancel()
        copiedResetTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1.5))
            if !Task.isCancelled { self?.copiedId = nil }
        }
    }

    // MARK: - Accounts

    @discardableResult
    public func addManual(_ input: ManualAccountInput) throws -> AccountSummary {
        let s = try engine.addManual(input: input)
        refreshCodes()
        return s
    }

    @discardableResult
    public func importURI(_ text: String) throws -> [AccountSummary] {
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard !lines.isEmpty else { throw AppError("Paste an otpauth:// or otpauth-migration:// link.") }
        var added: [AccountSummary] = []
        var lastError: Error?
        for l in lines {
            do { added += try engine.importUri(uri: l) } catch { lastError = error }
        }
        refreshCodes()
        if added.isEmpty, let lastError { throw lastError }
        return added
    }

    /// Decode a QR image through the core; fall back to Vision for detection.
    @discardableResult
    public func importQR(_ image: CGImage) async throws -> [AccountSummary] {
        let engine = self.engine
        let box = ScreenRegionCapture.CGImageBox(image)
        let added = try await background("Reading QR code…") { () -> [AccountSummary] in
            guard let rgba = QRImage.rgba(box.image) else { throw VaultError.QrNotFound }
            do {
                return try engine.importQrRgba(width: rgba.width, height: rgba.height, rgba: rgba.pixels)
            } catch VaultError.QrNotFound {
                let payloads = QRImage.visionPayloads(box.image)
                guard !payloads.isEmpty else { throw VaultError.QrNotFound }
                var out: [AccountSummary] = []
                var lastError: Error = VaultError.QrNotFound
                for p in payloads {
                    do { out += try engine.importUri(uri: p) } catch { lastError = error }
                }
                if out.isEmpty { throw lastError }
                return out
            }
        }
        refreshCodes()
        return added
    }

    public func update(_ accountId: String, issuer: String, label: String, tags: [String], pinned: Bool) throws {
        _ = try engine.updateAccount(accountId: accountId, patch: AccountPatch(
            issuer: issuer, label: label, pinned: pinned, sortOrder: nil, tags: tags))
        refreshCodes()
    }

    public func setPinned(_ accountId: String, _ pinned: Bool) throws {
        _ = try engine.updateAccount(accountId: accountId, patch: AccountPatch(
            issuer: nil, label: nil, pinned: pinned, sortOrder: nil, tags: nil))
        refreshCodes()
    }

    public func delete(_ accountId: String) throws {
        try engine.deleteAccount(accountId: accountId)
        refreshCodes()
    }

    public func reorder(_ orderedIds: [String]) throws {
        try engine.reorderAccounts(orderedIds: orderedIds)
        refreshCodes()
    }

    /// How the user re-authenticates to see a secret.
    public enum ExportAuth: Sendable {
        /// Touch ID / login password (system-auth mode), or nothing (no-prompt mode).
        case system
        case passphrase(String)
        case appPassword(String)
    }

    /// What `exportURI` needs in the current mode, unless the vault passphrase is used instead.
    public var exportAuthKind: ExportAuth {
        switch unlockMode {
        case .passphraseOnly: .passphrase("")
        case .keystoreAppPassword: .appPassword("")
        default: .system
        }
    }

    /// Re-authenticates according to the mode and returns the account's
    /// otpauth:// URI. Callers must not keep it.
    public func exportURI(_ accountId: String, auth: ExportAuth) async throws -> String {
        let engine = self.engine
        let title = codes.first { $0.account.id == accountId }.map { CodeFormat.title($0.account) } ?? "this account"
        switch auth {
        case .passphrase(let p):
            guard !p.isEmpty else { throw VaultError.PassphraseRequired }
            return try await background("Checking passphrase…") {
                try engine.exportAccountUriWithPassphrase(accountId: accountId, passphrase: p)
            }
        case .appPassword(let p):
            guard !p.isEmpty else { throw VaultError.AppPasswordRequired }
            try checkThrottle()
            do {
                let uri = try await background("Checking app password…") {
                    try engine.exportAccountUriWithAppPassword(accountId: accountId, appPassword: p)
                }
                appPasswordThrottle.reset()
                return uri
            } catch VaultError.WrongAppPassword {
                appPasswordThrottle.recordFailure(now: clock())
                throw VaultError.WrongAppPassword
            }
        case .system:
            let label = unlockMode == .keystoreNoPrompt ? "Loading…" : "Waiting for authentication…"
            return try await background(label) {
                try engine.exportAccountUri(accountId: accountId, authReason: "show the secret key for \(title)")
            }
        }
    }

    // MARK: - Selective file import

    public func stageImport(content: String, fileName: String, password: String?) async throws -> StageOutcome {
        let engine = self.engine
        engine.cancelImport()
        importSession = nil
        do {
            let cands = try await background("Reading file…") {
                try engine.stageImport(content: content, password: password)
            }
            pendingImportContent = nil
            importSession = ImportSession(
                fileName: fileName, candidates: cands,
                selected: Set(cands.filter { !$0.duplicate }.map(\.index)))
            return .staged
        } catch VaultError.ImportPasswordRequired {
            pendingImportContent = content
            return .needsPassword
        } catch VaultError.ImportWrongPassword {
            pendingImportContent = content
            return .wrongPassword
        } catch {
            pendingImportContent = nil
            throw error
        }
    }

    /// Retry the pending (password-protected) file with `password`.
    public func submitImportPassword(_ password: String, fileName: String) async throws -> StageOutcome {
        guard let content = pendingImportContent else { throw AppError("Choose the file again.") }
        return try await stageImport(content: content, fileName: fileName, password: password)
    }

    public func setImportSelection(_ index: UInt32, _ on: Bool) {
        guard var s = importSession else { return }
        if on { s.selected.insert(index) } else { s.selected.remove(index) }
        importSession = s
    }

    public func setImportSelectAll(_ on: Bool) {
        guard var s = importSession else { return }
        s.selected = on ? Set(s.candidates.filter { !$0.duplicate }.map(\.index)) : []
        importSession = s
    }

    /// Adds the selected entries. Returns the number added.
    public func commitImport() throws -> UInt32 {
        guard let s = importSession else { return 0 }
        defer {
            importSession = nil
            pendingImportContent = nil
        }
        let indices = s.selected.sorted()
        guard !indices.isEmpty else {
            engine.cancelImport()
            return 0
        }
        let n = try engine.commitImport(indices: indices)
        refreshCodes()
        return n
    }

    /// Always called when the import UI goes away without committing.
    public func cancelImport() {
        engine.cancelImport()
        importSession = nil
        pendingImportContent = nil
    }

    // MARK: - Settings

    public func updateSettings(_ s: VaultSettingsDto) throws {
        try engine.updateSettings(settings: s)
        settings = try? engine.getSettings()
    }

    /// What changing to `choice` asks of the user (mirrors the engine's rule).
    public func requirements(for choice: UnlockChoice) -> UnlockChangeRequirements {
        guard let current = unlockMode else { return UnlockChangeRequirements(vaultPassphrase: true, newAppPassword: false) }
        return unlockChangeRequirements(from: current, to: choice.mode)
    }

    /// Change the unlock configuration. `vaultPassphrase` is the current one
    /// (required for weakening changes, see `requirements(for:)`); the engine
    /// enforces it.
    public func changeUnlock(to choice: UnlockChoice, vaultPassphrase: String?, newAppPassword: String?) async throws {
        let mode = choice.mode
        if mode == .keystore && !systemAuthAvailable {
            throw AppError("\(PlatformText.systemAuthName(biometricKind)) is not available on this \(PlatformText.computer).")
        }
        let engine = self.engine
        let p = (vaultPassphrase?.isEmpty ?? true) ? nil : vaultPassphrase
        let ap = (newAppPassword?.isEmpty ?? true) ? nil : newAppPassword
        try await background("Changing how the vault opens…") {
            try engine.setUnlockMode(mode: mode, vaultPassphrase: p, newAppPassword: ap, requireBiometric: false)
        }
        appPasswordThrottle.reset()
        refreshStatus()
    }

    /// Sets the vault passphrase of a vault that has none (the forced sheet
    /// after unlocking an old vault). In system-auth mode the engine asks for
    /// Touch ID / the login password once more.
    public func setVaultPassphrase(_ passphrase: String) async throws {
        guard !passphrase.isEmpty else { throw AppError("Enter a vault passphrase.") }
        let engine = self.engine
        let label = unlockMode == .keystore ? "Waiting for authentication…" : "Saving passphrase…"
        try await background(label) {
            try engine.setVaultPassphrase(newPassphrase: passphrase, authReason: "set the vault passphrase for your two-factor codes")
        }
        refreshStatus()
    }

    public func changeVaultPassphrase(current: String, new: String) async throws {
        guard !current.isEmpty else { throw VaultError.PassphraseRequired }
        let engine = self.engine
        try await background("Saving passphrase…") {
            try engine.changeVaultPassphrase(current: current, newPassphrase: new)
        }
        refreshStatus()
    }

    public func changeAppPassword(vaultPassphrase: String, new: String) async throws {
        guard !vaultPassphrase.isEmpty else { throw VaultError.PassphraseRequired }
        let engine = self.engine
        try await background("Saving app password…") {
            try engine.changeAppPassword(vaultPassphrase: vaultPassphrase, newAppPassword: new)
        }
        appPasswordThrottle.reset()
        refreshStatus()
    }

    public func exportBackup(passphrase: String) async throws -> Data {
        guard !passphrase.isEmpty else { throw AppError("Enter a backup passphrase.") }
        let engine = self.engine
        return try await background("Encrypting backup…") { try engine.exportEncryptedBackup(passphrase: passphrase) }
    }

    public func importBackup(_ blob: Data, passphrase: String) async throws -> UInt32 {
        let engine = self.engine
        let n = try await background("Decrypting backup…") {
            try engine.importEncryptedBackup(blob: blob, passphrase: passphrase)
        }
        refreshCodes()
        return n
    }

    /// Deletes the vault file and its keychain entry. Irreversible.
    public func resetVault() async throws {
        let engine = self.engine
        try await background("Deleting vault…") { try engine.reset() }
        keychainKeyMissing = false
        autoUnlockSuppressed = false
        autoUnlockError = nil
        didLock()
        refreshStatus()
    }

    // MARK: - Errors

    /// Show `error` in the app alert unless it is a user cancellation.
    public func report(_ error: Error) {
        if let msg = ErrorText.message(for: error) {
            Self.log.error("operation failed: \(String(describing: type(of: error)), privacy: .public)")
            alertMessage = msg
        }
    }
}
