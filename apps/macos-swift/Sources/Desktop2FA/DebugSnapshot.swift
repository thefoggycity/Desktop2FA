// DEBUG-ONLY visual test harness. Compiled only when the DEBUG condition is set
// (`swift build` debug configuration); `swift build -c release`, which the
// release script uses, never sets it, so none of this exists in the shipped app.
//
// It lets a developer without Screen Recording permission see the UI: the app
// snapshots its own windows from inside its own process.
//
// Environment (all optional; nothing happens unless D2FA_SNAPSHOT_DIR is set):
//   D2FA_SNAPSHOT_DIR         directory for PNGs (created if missing)
//   D2FA_SNAPSHOT_TAG         file name prefix (default "snap")
//   D2FA_SNAPSHOT_DELAY       seconds before capturing (default 3)
//   D2FA_SNAPSHOT_QUIT        "1": quit after capturing
//   D2FA_SNAPSHOT_APPEARANCE  "light" | "dark" (forces NSApp.appearance)
//   D2FA_SNAPSHOT_SIZE        "WxH": main window content size
//   D2FA_SNAPSHOT_OPEN        add | link | qr | import | edit | export | settings | menubar | menubar-hosted
//   D2FA_SNAPSHOT_SETTINGS_SHEET  keychain-off | keychain-on | gate-none | gate-system | gate-app |
//                             vaultpassphrase | apppassword | exportbackup | importbackup | reset
//   D2FA_SNAPSHOT_SETUP       "keychain=0|1,gate=none|system|app": preset the first-run setup screen
//   D2FA_SNAPSHOT_HELP        "1": open the "How unlocking works" popover(s) once shown
//   D2FA_SNAPSHOT_USE_PASSPHRASE "1": the lock screen shows the vault passphrase form
//   D2FA_SNAPSHOT_ISOLATION   "usersession": pretend the keystore is readable by any user process
//   D2FA_SNAPSHOT_SYSTEM_AUTH "none" | "password": pretend there is no / only password system auth
//   D2FA_SNAPSHOT_IMPORT_FILE file the import sheet stages instead of asking with an open panel
//   D2FA_SNAPSHOT_SCROLL      "bottom": scroll every scroll view to its end before capturing
//   D2FA_SNAPSHOT_HIDE_CLASS  hide every view of this class name before capturing (diagnosis)
//   D2FA_SNAPSHOT_SEARCH      text typed into the toolbar search field
//   D2FA_DEBUG_FAKE_AUTH      ok | cancel | fail: REQUIRED for any snapshot or debug hook. Replaces
//                             LocalAuthentication with an authenticator that answers at once
//                             (never a system prompt). Honoured only with an explicit, non-default
//                             vault dir and a "local.desktop2fa.debug." keychain service; without
//                             it every D2FA_SNAPSHOT_* / D2FA_DEBUG_* launch exits immediately.
//   D2FA_SNAPSHOT_SCRIPT      ";"-separated steps run in ONE launch instead of the single capture:
//                             light | dark | wait=S | snap=TAG | settings | closesettings |
//                             sheet=NAME|none (settings sheet) | help=1|0 | usepass=1|0 |
//                             setup=K:G (K 0|1, G none|system|app) | sysauth=none|touchid|password |
//                             iso=usersession|perapp | lock | unlockpass | unlocksys | apppw=PW |
//                             reset (deletes the test vault and its keychain item, same binary) | quit
//   D2FA_DEBUG_UNLOCK_PASSPHRASE  unlocks a locked TEST vault with its vault passphrase at launch.
//                             Honoured only together with an explicit --vault-dir / D2FA_VAULT_DIR
//                             that is not the default vault directory. Never logged; removed
//                             from the process environment as soon as it is read.
//   D2FA_DEBUG_UNLOCK_APP_PASSWORDS  comma-separated app passwords tried in order on a locked
//                             app-password TEST vault; a snapshot is taken after each attempt
//                             (tag suffix -try1, -try2, …). Same rules as above.
//   D2FA_DEBUG_SETUP_MODE     passphrase | system | app | noprompt: if the TEST vault is
//                             uninitialized, create it in that mode at launch (so the keychain
//                             item belongs to this build), with D2FA_DEBUG_SETUP_PASSPHRASE and,
//                             for "app", D2FA_DEBUG_SETUP_APP_PASSWORD. Same rules as above.
//   D2FA_DEBUG_NOW            unix time: pin the model's clock and the countdown rings to it
//                             (frozen; e.g. to show rows in the last 5 s of their window).
//   Further script steps:     adduri=otpauth://… (adds accounts) | quitonclose=0|1 |
//                             closemain (performClose: on the main window, as ⌘W / the close
//                             button) | showmain | key=SPEC (synthesized key-down sent through
//                             NSApp.sendEvent, SPEC like cmd+n, cmd+shift+i, cmd+comma) |
//                             type=TEXT (into the focused field) | panel (host the menu bar panel) | closepanel | windows (log them) | scroll (every scroll view to its end) |
//                             state (log status / sheet / key window / activation policy)
//   D2FA_DEBUG_IMPORT_DEVKEY  path of a d2fa CLI .devkey: store that TEST vault key in this
//                             build's keychain item (service from --keychain-service) at launch.
//                             Same rules as above; also refused for the default keychain service.
#if DEBUG
import AppKit
import Desktop2FAKit
import SwiftUI
import VaultFFI

/// Live switches the step script flips; views observe them (DEBUG only).
@MainActor @Observable
final class DebugControl {
    static let shared = DebugControl()
    var settingsSheet: String?
    var settingsSheetRequest = 0
    var showHelp = false
    var usePassphrase = false
    var setupChoice: UnlockChoice?
}

/// Answers at once, never shows a system prompt (debug harness only).
final class ScriptedAuthenticator: UserAuthenticator, @unchecked Sendable {
    let answer: SecurityError?
    init(answer: SecurityError?) { self.answer = answer }
    func authenticate(reason: String, biometricOnly: Bool) throws {
        fputs("debug: scripted system authentication (\(answer == nil ? "ok" : "refused")) for: \(reason)\n", stderr)
        if let answer { throw answer }
    }
    func availableKind() -> BiometricKind { .touchId }
}

@MainActor
enum DebugSnapshot {
    private static let env = ProcessInfo.processInfo.environment
    private static var fakeAuthActive = false
    private static var scriptPassphrase: String?
    private static var closeController: QuitOnCloseController?

    /// D2FA_DEBUG_NOW (only with the fake authenticator active).
    static var pinnedNow: Date? {
        guard fakeAuthActive, let v = env["D2FA_DEBUG_NOW"], let t = TimeInterval(v) else { return nil }
        return Date(timeIntervalSince1970: t)
    }

    /// The model's clock: pinned when D2FA_DEBUG_NOW is set, else nil (wall clock).
    static func pinnedClock() -> (@Sendable () -> Date)? {
        guard let d = pinnedNow else { return nil }
        fputs("debug: clock pinned to \(d.timeIntervalSince1970)\n", stderr)
        return { d }
    }

    /// The explicit, non-default test vault directory, if any.
    private static func explicitTestVaultDir() -> URL? {
        let args = CommandLine.arguments
        var dir: String?
        if let i = args.firstIndex(of: "--vault-dir"), i + 1 < args.count, !args[i + 1].isEmpty { dir = args[i + 1] }
        if dir == nil, let v = env["D2FA_VAULT_DIR"], !v.isEmpty { dir = v }
        guard let dir else { return nil }
        let explicit = URL(fileURLWithPath: (dir as NSString).expandingTildeInPath).standardizedFileURL.resolvingSymlinksInPath()
        let real = AppConfig.defaultVaultDirectory().standardizedFileURL.resolvingSymlinksInPath()
        return explicit.path == real.path ? nil : explicit
    }

    /// Called before the model exists: the injected authenticator, or nil (real LocalAuthentication).
    static func scriptedAuthenticator() -> UserAuthenticator? {
        guard let mode = env["D2FA_DEBUG_FAKE_AUTH"] else { return nil }
        let config = AppConfig.resolve()
        guard explicitTestVaultDir() != nil, config.keychainService.hasPrefix("local.desktop2fa.debug.") else {
            fputs("debug: D2FA_DEBUG_FAKE_AUTH ignored: needs an explicit test vault dir and a local.desktop2fa.debug.* keychain service\n", stderr)
            return nil
        }
        fakeAuthActive = true
        switch mode {
        case "cancel": return ScriptedAuthenticator(answer: .Cancelled)
        case "fail": return ScriptedAuthenticator(answer: .AuthFailed)
        default: return ScriptedAuthenticator(answer: nil)
        }
    }

    /// Any snapshot / debug hook requested in this launch?
    private static var harnessRequested: Bool {
        env.keys.contains { ($0.hasPrefix("D2FA_SNAPSHOT_") || $0.hasPrefix("D2FA_DEBUG_")) && $0 != "D2FA_DEBUG_FAKE_AUTH" }
    }

    /// Settings sheet requested via D2FA_SNAPSHOT_SETTINGS_SHEET (read by SettingsView).
    static var settingsSheet: String? { env["D2FA_SNAPSHOT_SETTINGS_SHEET"] }
    /// Setup preset via D2FA_SNAPSHOT_SETUP (read by SetupView).
    static var setupChoice: UnlockChoice? {
        guard let spec = env["D2FA_SNAPSHOT_SETUP"] else { return nil }
        var c = UnlockChoice(useKeychain: true, gate: .system)
        for part in spec.split(separator: ",") {
            let kv = part.split(separator: "=").map(String.init)
            guard kv.count == 2 else { continue }
            if kv[0] == "keychain" { c.useKeychain = kv[1] == "1" }
            if kv[0] == "gate" { c.gate = kv[1] == "app" ? .appPassword : (OpenGate(rawValue: kv[1]) ?? .system) }
        }
        return c
    }
    /// D2FA_SNAPSHOT_HELP=1: help popovers open themselves once shown.
    static var showHelp: Bool { env["D2FA_SNAPSHOT_HELP"] == "1" }
    /// D2FA_SNAPSHOT_USE_PASSPHRASE=1: the lock screen starts on the passphrase form.
    static var usePassphrase: Bool { env["D2FA_SNAPSHOT_USE_PASSPHRASE"] == "1" }
    /// File the import sheet uses instead of showing an open panel (D2FA_SNAPSHOT_IMPORT_FILE).
    static var importFile: URL? { env["D2FA_SNAPSHOT_IMPORT_FILE"].map { URL(fileURLWithPath: $0) } }

    static func appearanceOverride() {
        switch env["D2FA_SNAPSHOT_APPEARANCE"] {
        case "dark": NSApp.appearance = NSAppearance(named: .darkAqua)
        case "light": NSApp.appearance = NSAppearance(named: .aqua)
        default: break
        }
    }

    static func start(model: VaultModel, router: UIRouter, closeController: QuitOnCloseController) {
        self.closeController = closeController
        if harnessRequested && !fakeAuthActive {
            fputs("debug: refusing to run the harness without D2FA_DEBUG_FAKE_AUTH (no system prompts allowed)\n", stderr)
            exit(2)
        }
        if let p = env["D2FA_DEBUG_UNLOCK_PASSPHRASE"], env["D2FA_SNAPSHOT_SCRIPT"] != nil {
            scriptPassphrase = p
            unsetenv("D2FA_DEBUG_UNLOCK_PASSPHRASE")
        }
        appearanceOverride()
        if env["D2FA_SNAPSHOT_ISOLATION"] == "usersession" { model.overrideKeystoreIsolationForSnapshot(.userSession) }
        switch env["D2FA_SNAPSHOT_SYSTEM_AUTH"] {
        case "none": model.overrideSystemAuthForSnapshot(.none)
        case "password": model.overrideSystemAuthForSnapshot(.systemPassword)
        default: break
        }
        importDevKeyIfRequested(model: model)
        setupIfRequested(model: model)
        guard let dirPath = env["D2FA_SNAPSHOT_DIR"], !dirPath.isEmpty else {
            unlockIfRequested(model: model)
            return
        }
        let dir = URL(fileURLWithPath: dirPath, isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let delay = Double(env["D2FA_SNAPSHOT_DELAY"] ?? "") ?? 3
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(0.8))
            // SwiftUI does not always open the Window scene when launched in the background.
            if mainWindow()?.isVisible != true {
                performMenuItem { $0.keyEquivalent == "0" && $0.keyEquivalentModifierMask == .command }
                try? await Task.sleep(for: .seconds(0.8))
            }
            sizeMainWindow()
            NSApp.activate(ignoringOtherApps: true)
            mainWindow()?.makeKeyAndOrderFront(nil)
            if let script = env["D2FA_SNAPSHOT_SCRIPT"] {
                await runScript(script, dir: dir, model: model, router: router)
                exit(0)
            }
            // Unlock only once the locked layout is on screen, as a user would.
            if env["D2FA_DEBUG_UNLOCK_PASSPHRASE"] != nil {
                try? await Task.sleep(for: .seconds(0.8))
                unlockIfRequested(model: model)
                try? await Task.sleep(for: .seconds(1.5))
                // D2FA_SNAPSHOT_RELOCK=N: lock and unlock again N times (layout round trips).
                for _ in 0..<(Int(env["D2FA_SNAPSHOT_RELOCK"] ?? "") ?? 0) {
                    model.lock()
                    try? await Task.sleep(for: .seconds(1))
                    unlockIfRequested(model: model)
                    try? await Task.sleep(for: .seconds(1.5))
                }
                if env["D2FA_SNAPSHOT_FINAL_LOCK"] == "1" {
                    model.lock()
                    try? await Task.sleep(for: .seconds(1))
                }
            }
            if let list = env["D2FA_DEBUG_UNLOCK_APP_PASSWORDS"] {
                unsetenv("D2FA_DEBUG_UNLOCK_APP_PASSWORDS")
                if isExplicitTestVault(model: model, hook: "D2FA_DEBUG_UNLOCK_APP_PASSWORDS") {
                    try? await Task.sleep(for: .seconds(0.8))
                    for (i, pw) in list.split(separator: ",").map(String.init).enumerated() {
                        // Typed into the lock screen's field and submitted, as a user would.
                        await typeIntoSecureField(pw, submit: true)
                        for _ in 0..<20 where model.busy != nil { try? await Task.sleep(for: .seconds(0.25)) }
                        try? await Task.sleep(for: .seconds(0.8))
                        fputs("debug: app password try \(i + 1): \(model.status == .unlocked ? "unlocked" : "still locked")\n", stderr)
                        captureAll(to: dir, tag: "\(env["D2FA_SNAPSHOT_TAG"] ?? "snap")-try\(i + 1)")
                    }
                }
            }
            if let s = env["D2FA_SNAPSHOT_SEARCH"] { await typeSearch(s) }
            try? await Task.sleep(for: .seconds(0.5))
            open(env["D2FA_SNAPSHOT_OPEN"], model: model, router: router)
            try? await Task.sleep(for: .seconds(delay))
            if env["D2FA_SNAPSHOT_SCROLL"] == "bottom" {
                for w in NSApp.windows where w.isVisible { scrollToBottom(w.contentView) }
                try? await Task.sleep(for: .seconds(0.6))
            }
            if let cls = env["D2FA_SNAPSHOT_HIDE_CLASS"] {
                for w in NSApp.windows { hide(cls, in: w.contentView?.superview) }
                try? await Task.sleep(for: .seconds(0.4))
            }
            captureAll(to: dir, tag: env["D2FA_SNAPSHOT_TAG"] ?? "snap")
            if env["D2FA_SNAPSHOT_QUIT"] == "1" { exit(0) }
        }
    }

    // MARK: Test-vault unlock

    /// True only for an explicit --vault-dir / D2FA_VAULT_DIR that is not the
    /// default vault directory and is the one the model uses.
    private static func isExplicitTestVault(model: VaultModel, hook key: String) -> Bool {
        guard let explicit = explicitTestVaultDir(),
              model.config.vaultDirectory.standardizedFileURL.resolvingSymlinksInPath().path == explicit.path else {
            fputs("debug: \(key) ignored: requires an explicit, non-default --vault-dir / D2FA_VAULT_DIR\n", stderr)
            return false
        }
        return true
    }

    // MARK: Step script

    private static func runScript(_ script: String, dir: URL, model: VaultModel, router: UIRouter) async {
        let c = DebugControl.shared
        for raw in script.split(separator: ";").map({ $0.trimmingCharacters(in: .whitespaces) }) where !raw.isEmpty {
            let parts = raw.split(separator: "=", maxSplits: 1).map(String.init)
            let cmd = parts[0], arg = parts.count > 1 ? parts[1] : ""
            switch cmd {
            case "light": NSApp.appearance = NSAppearance(named: .aqua)
            case "dark": NSApp.appearance = NSAppearance(named: .darkAqua)
            case "wait": try? await Task.sleep(for: .seconds(Double(arg) ?? 1))
            case "snap": captureAll(to: dir, tag: arg)
            case "settings": openSettings()
            case "closesettings":
                for w in NSApp.windows where w.identifier?.rawValue.contains("Settings") == true || w.title.contains("Settings") { w.close() }
            case "sheet":
                c.settingsSheet = arg == "none" ? nil : arg
                c.settingsSheetRequest += 1
            case "help": c.showHelp = arg == "1"
            case "usepass": c.usePassphrase = arg == "1"
            case "setup":
                let kv = arg.split(separator: ":").map(String.init)
                if kv.count == 2 {
                    c.setupChoice = UnlockChoice(useKeychain: kv[0] == "1",
                                                 gate: kv[1] == "app" ? .appPassword : (OpenGate(rawValue: kv[1]) ?? .system))
                }
            case "sysauth":
                model.overrideSystemAuthForSnapshot(arg == "none" ? .none : arg == "password" ? .systemPassword : .touchId)
            case "iso": model.overrideKeystoreIsolationForSnapshot(arg == "usersession" ? .userSession : .perApp)
            case "lock": router.sheet = nil; model.lock()
            case "unlockpass":
                if let p = scriptPassphrase, isExplicitTestVault(model: model, hook: "unlockpass") {
                    do { try await model.unlockWithPassphrase(p) } catch { fputs("debug: unlockpass failed\n", stderr) }
                }
            case "unlocksys":
                do { try await model.unlockWithSystem() } catch {
                    fputs("debug: unlocksys: \(ErrorText.message(for: error) ?? "cancelled")\n", stderr)
                }
            case "apppw":
                guard isExplicitTestVault(model: model, hook: "apppw") else { break }
                await typeIntoSecureField(arg, submit: true)
                try? await Task.sleep(for: .seconds(0.3))
                for _ in 0..<40 where model.busy != nil { try? await Task.sleep(for: .seconds(0.25)) }
                fputs("debug: app password attempt: \(model.status == .unlocked ? "unlocked" : "still locked")\n", stderr)
            case "reset":
                guard isExplicitTestVault(model: model, hook: "reset"),
                      model.config.keychainService.hasPrefix("local.desktop2fa.debug.") else { break }
                do { try await model.resetVault(); fputs("debug: test vault and its keychain item deleted\n", stderr) }
                catch { fputs("debug: reset failed: \(ErrorText.message(for: error) ?? "?")\n", stderr) }
            case "adduri":
                do { let a = try model.importURI(arg); fputs("debug: added \(a.count) account(s)\n", stderr) }
                catch { fputs("debug: adduri failed: \(ErrorText.message(for: error) ?? "?")\n", stderr) }
            case "quitonclose":
                closeController?.preferences.quitOnMainWindowClose = arg == "1"
                fputs("debug: quitOnMainWindowClose=\(arg == "1")\n", stderr)
            case "closemain":
                if let w = mainWindow(), w.isVisible { fputs("debug: performClose on main window '\(w.identifier?.rawValue ?? "nil")'\n", stderr); w.performClose(nil) }
                else { fputs("debug: closemain: no main window\n", stderr) }
            case "showmain": WindowActivation.showMain(using: router.openMainWindow)
            case "key": sendKey(arg)
            case "type":
                if let tv = NSApp.keyWindow?.firstResponder as? NSTextView { tv.insertText(arg, replacementRange: tv.selectedRange()) }
                else { fputs("debug: type: no text view is first responder\n", stderr) }
            case "panel": hostMenuBarPanel(model: model, router: router)
            case "closepanel": hostedPanel?.close(); hostedPanel = nil
            case "windows": logWindows()
            case "policy": NSApp.setActivationPolicy(arg == "regular" ? .regular : .accessory)
            case "menuupdate": NSApp.mainMenu?.items.forEach { $0.submenu?.update() }
            case "scroll": for w in NSApp.windows where w.isVisible { scrollToBottom(w.contentView) }
            case "state": logState(model: model, router: router)
            case "quit": scriptPassphrase = nil; exit(0)
            default: fputs("debug: unknown step \(cmd)\n", stderr)
            }
            try? await Task.sleep(for: .seconds(0.6))
        }
        scriptPassphrase = nil
    }

    private static func setupIfRequested(model: VaultModel) {
        let key = "D2FA_DEBUG_SETUP_MODE"
        guard let m = env[key], isExplicitTestVault(model: model, hook: key) else { return }
        guard model.status == .uninitialized else {
            fputs("debug: \(key) ignored: test vault already exists\n", stderr)
            return
        }
        let choice: UnlockChoice
        switch m {
        case "passphrase": choice = UnlockChoice(useKeychain: false, gate: .system)
        case "system": choice = UnlockChoice(useKeychain: true, gate: .system)
        case "app": choice = UnlockChoice(useKeychain: true, gate: .appPassword)
        case "noprompt": choice = UnlockChoice(useKeychain: true, gate: .none)
        default: fputs("debug: \(key): unknown mode\n", stderr); return
        }
        let pass = env["D2FA_DEBUG_SETUP_PASSPHRASE"] ?? ""
        let app = env["D2FA_DEBUG_SETUP_APP_PASSWORD"]
        unsetenv("D2FA_DEBUG_SETUP_PASSPHRASE")
        unsetenv("D2FA_DEBUG_SETUP_APP_PASSWORD")
        Task { @MainActor in
            do {
                try await model.setup(vaultPassphrase: pass, choice: choice, appPassword: app)
                fputs("debug: created \(m) test vault\n", stderr)
            } catch { fputs("debug: \(m) test vault setup failed: \(ErrorText.message(for: error) ?? "?")\n", stderr) }
        }
    }

    private static func importDevKeyIfRequested(model: VaultModel) {
        let key = "D2FA_DEBUG_IMPORT_DEVKEY"
        guard let path = env[key], isExplicitTestVault(model: model, hook: key) else { return }
        guard model.config.keychainService != AppConfig.defaultKeychainService else {
            fputs("debug: \(key) ignored: default keychain service\n", stderr)
            return
        }
        guard let text = try? String(contentsOfFile: path, encoding: .utf8),
              let line = text.split(separator: "\n").first(where: { !$0.hasPrefix("#") }) else {
            fputs("debug: \(key): unreadable\n", stderr)
            return
        }
        let parts = line.split(separator: " ").map(String.init)
        guard parts.count >= 2, parts[0] == model.engine.vaultId() else {
            fputs("debug: \(key): key file is not for this vault\n", stderr)
            return
        }
        let hex = Array(parts[1].utf8)
        var bytes = Data()
        var i = 0
        while i + 1 < hex.count, let b = UInt8(String(decoding: hex[i...i + 1], as: UTF8.self), radix: 16) {
            bytes.append(b); i += 2
        }
        do {
            try model.storeKeyForSnapshotTesting(vaultId: parts[0], key: bytes, requireBiometric: parts.count > 2 && parts[2] == "true")
            fputs("debug: stored test vault key in keychain\n", stderr)
        } catch { fputs("debug: \(key): store failed\n", stderr) }
    }

    private static func unlockIfRequested(model: VaultModel) {
        let key = "D2FA_DEBUG_UNLOCK_PASSPHRASE"
        guard var pass = env[key], !pass.isEmpty else { return }
        unsetenv(key)
        defer { pass = "" }
        guard isExplicitTestVault(model: model, hook: key) else { return }
        guard model.status == .locked else {
            fputs("debug: \(key) ignored: vault is not locked\n", stderr)
            return
        }
        let p = pass
        Task { @MainActor in
            do { try await model.unlockWithPassphrase(p) } catch {
                fputs("debug: test-vault unlock failed\n", stderr)
            }
        }
    }

    // MARK: Windows

    private static func logWindows() {
        for w in NSApp.windows where w.isVisible {
            fputs("debug: visible window id=\(w.identifier?.rawValue ?? "nil") title='\(w.title)' key=\(w.isKeyWindow) frame=\(w.frame)\n", stderr)
        }
        fputs("debug: visible windows: \(NSApp.windows.filter { $0.isVisible && $0.frame.width > 40 }.count)\n", stderr)
    }

    private static func logState(model: VaultModel, router: UIRouter) {
        let policy = NSApp.activationPolicy() == .accessory ? "accessory" : NSApp.activationPolicy() == .regular ? "regular" : "prohibited"
        let sheet = router.sheet.map { "\($0.id)" } ?? "none"
        let key = NSApp.keyWindow.map { "\($0.identifier?.rawValue ?? "nil")/'\($0.title)'" } ?? "none"
        let responder = NSApp.keyWindow?.firstResponder.map { "\(type(of: $0))" } ?? "none"
        var sel = ""
        if let tv = NSApp.keyWindow?.firstResponder as? NSTextView { sel = " selection=\(tv.selectedRange()) text=\(tv.string.count)ch" }
        fputs("debug: state status=\(model.status) sheet=\(sheet) policy=\(policy) active=\(NSApp.isActive) key=\(key) responder=\(responder)\(sel) searchFocusRequest=\(router.searchFocusRequest)\n", stderr)
        var parts: [String] = []
        for top in NSApp.mainMenu?.items ?? [] {
            var keys: [String] = []
            for item in top.submenu?.items ?? [] where !item.keyEquivalent.isEmpty {
                let shift = item.keyEquivalentModifierMask.contains(.shift) ? "⇧" : ""
                keys.append(item.title + "=" + shift + item.keyEquivalent + (item.isEnabled ? "" : "(disabled)"))
            }
            parts.append(top.title + "[" + keys.joined(separator: ",") + "]")
        }
        let mainMenu = parts.joined(separator: " ")
        fputs("debug: mainMenu \(mainMenu)\n", stderr)
    }

    /// A key-down as the window server would deliver it, through NSApp.sendEvent
    /// (key window first, then the main menu's key equivalents). Not a HID event.
    private static func sendKey(_ spec: String) {
        var mods: NSEvent.ModifierFlags = []
        var key = ""
        for part in spec.lowercased().split(separator: "+").map(String.init) {
            switch part {
            case "cmd": mods.insert(.command)
            case "shift": mods.insert(.shift)
            case "opt": mods.insert(.option)
            case "ctrl": mods.insert(.control)
            case "comma": key = ","
            default: key = part
            }
        }
        let chars = mods.contains(.shift) ? key.uppercased() : key
        let codes: [String: UInt16] = ["a": 0, "c": 8, "v": 9, "x": 7, "n": 45, "i": 34, "k": 40, "l": 37, "0": 29, ",": 43, "w": 13, "q": 12]
        let w = NSApp.keyWindow
        guard let ev = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: mods,
                                        timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: w?.windowNumber ?? 0,
                                        context: nil, characters: chars, charactersIgnoringModifiers: key,
                                        isARepeat: false, keyCode: codes[key] ?? 0) else { return }
        fputs("debug: key \(spec) -> key window \(w?.identifier?.rawValue ?? w?.title ?? "none")\n", stderr)
        NSApp.sendEvent(ev)
    }

    static func mainWindow() -> NSWindow? {
        NSApp.windows.first { $0.identifier?.rawValue.hasPrefix(WindowID.main) == true }
            ?? NSApp.windows.first { $0.title == "Desktop 2FA" }
    }

    private static func sizeMainWindow() {
        guard let s = env["D2FA_SNAPSHOT_SIZE"], let w = mainWindow() else { return }
        let parts = s.split(separator: "x").compactMap { Double($0) }
        guard parts.count == 2 else { return }
        var frame = w.frameRect(forContentRect: NSRect(x: 0, y: 0, width: parts[0], height: parts[1]))
        frame.origin = NSPoint(x: 80, y: (NSScreen.main?.visibleFrame.maxY ?? 900) - frame.height - 40)
        w.setFrame(frame, display: true)
    }

    /// Types into the first secure field of the main window via its field
    /// editor (so the SwiftUI binding updates) and optionally presses Return.
    private static func typeIntoSecureField(_ text: String, submit: Bool) async {
        guard let w = mainWindow(), let field = findView(in: w.contentView?.superview, NSSecureTextField.self) else {
            fputs("debug: no secure field\n", stderr)
            return
        }
        w.makeFirstResponder(field)
        try? await Task.sleep(for: .seconds(0.2))
        guard let editor = field.currentEditor() as? NSTextView else { return }
        editor.selectAll(nil)
        editor.insertText(text, replacementRange: editor.selectedRange())
        try? await Task.sleep(for: .seconds(0.2))
        if submit { editor.insertNewline(nil) }
    }

    private static func typeSearch(_ text: String) async {
        guard let w = mainWindow() else { return }
        if let field = findView(in: w.contentView?.superview, NSSearchField.self) {
            w.makeFirstResponder(field)
            field.stringValue = text
            // Post a text-change notification so the SwiftUI binding updates.
            NotificationCenter.default.post(name: NSControl.textDidChangeNotification, object: field,
                                            userInfo: ["NSFieldEditor": w.fieldEditor(true, for: field) as Any])
            (field.delegate as? NSSearchFieldDelegate)?.controlTextDidChange?(
                Notification(name: NSControl.textDidChangeNotification, object: field))
        }
        try? await Task.sleep(for: .seconds(0.3))
    }

    private static func open(_ what: String?, model: VaultModel, router: UIRouter) {
        guard let what else { return }
        let first = model.codes.first(where: { $0.account.otpType != .hotp })?.account ?? model.codes.first?.account
        switch what {
        case "add": router.sheet = .add(.manual)
        case "link": router.sheet = .add(.link)
        case "qr": router.sheet = .add(.qr)
        case "import": router.sheet = .importFile
        case "edit": if let first { router.sheet = .edit(first) }
        case "export": if let first { router.sheet = .export(first) }
        case "settings": openSettings()
        case "menubar": openMenuBarPanel()
        case "menubar-hosted": hostMenuBarPanel(model: model, router: router)
        default: fputs("debug: unknown D2FA_SNAPSHOT_OPEN \(what)\n", stderr)
        }
    }

    private static func openSettings() {
        performMenuItem { $0.keyEquivalent == "," && $0.keyEquivalentModifierMask == .command }
    }

    private static func performMenuItem(where match: (NSMenuItem) -> Bool) {
        for top in NSApp.mainMenu?.items ?? [] {
            guard let menu = top.submenu else { continue }
            menu.update()
            if let idx = menu.items.firstIndex(where: match) {
                menu.performActionForItem(at: idx)
                return
            }
        }
        fputs("debug: menu item not found\n", stderr)
    }

    private static func openMenuBarPanel() {
        for w in NSApp.windows where String(describing: type(of: w)).contains("StatusBar") {
            if let button = findView(in: w.contentView, NSStatusBarButton.self), w.title == "Item-0" || w.frame.minY >= 0 {
                // SwiftUI's MenuBarExtra reacts to mouse events, not to performClick.
                let p = button.convert(NSPoint(x: button.bounds.midX, y: button.bounds.midY), to: nil)
                func event(_ type: NSEvent.EventType) -> NSEvent? {
                    NSEvent.mouseEvent(with: type, location: p, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                                       windowNumber: w.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1)
                }
                // Queue the mouse-up first: the button tracks the mouse until it sees one.
                if let up = event(.leftMouseUp) { NSApp.postEvent(up, atStart: false) }
                if let down = event(.leftMouseDown) { w.sendEvent(down) }
                return
            }
        }
        fputs("debug: status item not found\n", stderr)
    }

    /// The status item cannot be clicked programmatically; host the same panel view in a
    /// plain popover-material window instead (content fidelity only, not the real chrome).
    private static var hostedPanel: NSWindow?
    private static func hostMenuBarPanel(model: VaultModel, router: UIRouter) {
        let host = NSHostingView(rootView: MenuBarPanel().environment(model).environment(router))
        let effect = NSVisualEffectView(frame: NSRect(x: 0, y: 0, width: 360, height: 460))
        effect.material = .popover
        effect.state = .active
        host.frame = effect.bounds
        host.autoresizingMask = [.width, .height]
        effect.addSubview(host)
        let w = NSWindow(contentRect: effect.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        w.title = "MenuBarPanel (hosted)"
        w.contentView = effect
        w.isReleasedWhenClosed = false
        w.setFrameOrigin(NSPoint(x: 900, y: 300))
        w.makeKeyAndOrderFront(nil)
        hostedPanel = w
    }

    static func findView<T: NSView>(in root: NSView?, _ type: T.Type) -> T? {
        guard let root else { return nil }
        if let v = root as? T { return v }
        for s in root.subviews { if let v = findView(in: s, type) { return v } }
        return nil
    }

    private static func hide(_ cls: String, in v: NSView?) {
        guard let v else { return }
        if String(describing: type(of: v)) == cls { v.isHidden = true }
        v.subviews.forEach { hide(cls, in: $0) }
    }

    private static func scrollToBottom(_ root: NSView?) {
        guard let root else { return }
        if let sv = root as? NSScrollView, let doc = sv.documentView {
            let y = doc.isFlipped ? max(0, doc.bounds.height - sv.contentView.bounds.height) : 0
            sv.contentView.scroll(to: NSPoint(x: 0, y: y))
            sv.reflectScrolledClipView(sv.contentView)
        }
        root.subviews.forEach { scrollToBottom($0) }
    }

    // MARK: Capture

    private static func captureAll(to dir: URL, tag: String) {
        var n = 0
        for w in NSApp.windows {
            fputs("debug: window \(type(of: w)) '\(w.title)' visible=\(w.isVisible) frame=\(w.frame)\n", stderr)
        }
        for w in NSApp.windows where w.isVisible && w.frame.width > 40 && w.frame.height > 40 {
            n += 1
            let name = "\(tag)-\(n)-\(slug(w))"
            // 1. Window-server composite of this window only (own process, no Screen Recording needed).
            if let img = windowServerImage(w) { write(img, dir.appendingPathComponent("\(name)-ws.png")) }
            else { fputs("debug: window-server capture failed for \(name)\n", stderr) }
            // 2. In-process rendering of the frame view (title bar + content, no compositor effects).
            if let frameView = w.contentView?.superview, let rep = frameView.bitmapImageRepForCachingDisplay(in: frameView.bounds) {
                frameView.cacheDisplay(in: frameView.bounds, to: rep)
                if let cg = rep.cgImage { write(cg, dir.appendingPathComponent("\(name)-cache.png")) }
            }
            // 3. View tree, to locate thin views (separators, hairlines) by frame.
            var lines: [String] = [
                "styleMask=\(w.styleMask.rawValue) toolbarStyle=\(w.toolbarStyle.rawValue) titlebarSeparatorStyle=\(w.titlebarSeparatorStyle.rawValue) "
                + "titlebarAppearsTransparent=\(w.titlebarAppearsTransparent) titleVisibility=\(w.titleVisibility.rawValue) "
                + "toolbar=\(w.toolbar.map { "\($0.identifier) baseline=\($0.showsBaselineSeparator) items=\($0.items.map(\.itemIdentifier.rawValue))" } ?? "nil") "
                + "appearance=\(w.effectiveAppearance.name.rawValue)",
            ]
            dumpTree(w.contentView?.superview, depth: 0, into: &lines, window: w)
            try? lines.joined(separator: "\n").write(to: dir.appendingPathComponent("\(name)-tree.txt"), atomically: true, encoding: .utf8)
        }
    }

    private static func slug(_ w: NSWindow) -> String {
        let base = w.title.isEmpty ? String(describing: type(of: w)) : w.title
        return base.filter { $0.isLetter || $0.isNumber }
    }

    private typealias ListCreateImage = @convention(c) (CGRect, UInt32, UInt32, UInt32) -> Unmanaged<CGImage>?

    /// `CGWindowListCreateImage` is marked unavailable in the Swift SDK; reach it through dlsym.
    private static func windowServerImage(_ w: NSWindow) -> CGImage? {
        guard let h = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_LAZY),
              let sym = dlsym(h, "CGWindowListCreateImage") else { return nil }
        let fn = unsafeBitCast(sym, to: ListCreateImage.self)
        // kCGWindowListOptionIncludingWindow = 1 << 3; kCGWindowImageBoundsIgnoreFraming = 1 << 0,
        // kCGWindowImageBestResolution = 1 << 3. CGRect.null = the window's own bounds.
        guard let img = fn(.null, 1 << 3, UInt32(w.windowNumber), (1 << 0) | (1 << 3))?.takeRetainedValue(),
              img.width > 1, img.height > 1 else { return nil }
        return img
    }

    private static func write(_ img: CGImage, _ url: URL) {
        let rep = NSBitmapImageRep(cgImage: img)
        try? rep.representation(using: .png, properties: [:])?.write(to: url)
    }

    private static func dumpTree(_ v: NSView?, depth: Int, into lines: inout [String], window: NSWindow) {
        guard let v, depth < 40 else { return }
        let r = v.convert(v.bounds, to: nil)
        let thin = (r.width <= 2 || r.height <= 2) && !v.isHidden ? "  <-- THIN" : ""
        lines.append("\(String(repeating: "  ", count: depth))\(type(of: v)) \(Int(r.minX)),\(Int(window.frame.height - r.maxY)) \(Int(r.width))x\(Int(r.height))\(v.isHidden ? " hidden" : "") a=\(String(format: "%.2f", v.alphaValue))\(thin)")
        for s in v.subviews { dumpTree(s, depth: depth + 1, into: &lines, window: window) }
    }
}
#endif
