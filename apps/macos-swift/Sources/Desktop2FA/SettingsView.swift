import AppKit
import Desktop2FAKit
import SwiftUI
import UniformTypeIdentifiers
import VaultFFI

struct SettingsView: View {
    @Environment(VaultModel.self) private var model

    var body: some View {
        Group {
            switch model.status {
            case .unlocked:
                if model.needsVaultPassphrase {
                    Text("Set a vault passphrase in the Desktop 2FA window first.")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    UnlockedSettings()
                }
            case .locked:
                VStack {
                    Text("Unlock to change settings.").foregroundStyle(.secondary)
                    UnlockView(compact: true)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .uninitialized:
                Text("Set up Desktop 2FA in its main window first.")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(width: 520, height: 560)
        .onAppear { model.requestAutoUnlock() }
    }
}

private struct UnlockedSettings: View {
    @Environment(VaultModel.self) private var model
    @Environment(AppPreferences.self) private var preferences

    enum Sheet: Identifiable {
        case changeUnlock(UnlockChoice), vaultPassphrase, appPassword, exportBackup, importBackup(Data, String), reset
        var id: String {
            switch self {
            case .changeUnlock(let c): "unlock-\(c.useKeychain)-\(c.gate.rawValue)"
            case .vaultPassphrase: "vp"
            case .appPassword: "ap"
            case .exportBackup: "exp"
            case .importBackup(_, let n): "imp-\(n)"
            case .reset: "reset"
            }
        }
    }

    @State private var sheet: Sheet?
    @State private var message: String?
    /// The "when opening" choice shown (greyed) while the keychain is off.
    @State private var parkedGate: OpenGate?

    private var settings: VaultSettingsDto? { model.settings }
    private var current: UnlockChoice {
        var c = model.unlockChoice ?? UnlockChoice(useKeychain: true, gate: .system)
        if !c.useKeychain { c.gate = parkedGate ?? (model.systemAuthAvailable ? .system : .appPassword) }
        return c
    }

    private var keychainBinding: Binding<Bool> {
        Binding(get: { current.useKeychain }, set: { on in
            guard on != current.useKeychain else { return }
            var c = current
            c.useKeychain = on
            sheet = .changeUnlock(c)
        })
    }

    private var gateBinding: Binding<OpenGate> {
        Binding(get: { current.gate }, set: { g in
            guard g != current.gate, current.useKeychain else { return }
            sheet = .changeUnlock(UnlockChoice(useKeychain: true, gate: g))
        })
    }

    private var biometricOnly: Bool { model.unlockMode == .keystore && model.requireBiometric == true }

    var body: some View {
        Form {
            Section {
                LabeledContent("Vault passphrase") {
                    HStack {
                        Text("Set").foregroundStyle(.secondary)
                        Button("Change…") { sheet = .vaultPassphrase }
                    }
                }
                .help(PlatformText.vaultPassphraseHelp)
                VStack(alignment: .leading, spacing: 4) {
                    Toggle(PlatformText.keychainSwitch, isOn: keychainBinding)
                        .help(PlatformText.keychainHelp)
                    if model.showsKeystoreWarning { KeystoreWarning() }
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text(PlatformText.gateGroupTitle)
                    OpenGatePicker(selection: gateBinding, kind: model.biometricKind)
                }
                .disabled(!current.useKeychain)
                .foregroundStyle(current.useKeychain ? .primary : .secondary)
                if current.useKeychain && current.gate == .appPassword {
                    LabeledContent("App password") {
                        Button("Change…") { sheet = .appPassword }
                    }
                }
                if biometricOnly {
                    Text("This vault requires Touch ID (no password fallback), as set by an earlier version.")
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } header: {
                HStack(spacing: 6) {
                    Text("Unlocking")
                    UnlockHelpButton()
                }
            }

            Section("Locking") {
                Picker("Auto-lock after", selection: binding(\.autoLockSecs)) {
                    Text("Never").tag(UInt32(0))
                    ForEach([1, 2, 5, 10, 15, 30, 60], id: \.self) { m in
                        Text("\(m) minute\(m == 1 ? "" : "s")").tag(UInt32(m * 60))
                    }
                    if let v = settings?.autoLockSecs, v != 0, ![1, 2, 5, 10, 15, 30, 60].contains(Int(v) / 60) || v % 60 != 0 {
                        Text("\(v) seconds").tag(v)
                    }
                }
                Toggle("Lock when the Mac sleeps, the screen locks or the user switches", isOn: binding(\.lockOnSleep))
            }

            Section("Clipboard") {
                Picker("Clear copied codes after", selection: binding(\.clipboardClearSecs)) {
                    Text("Never").tag(UInt32(0))
                    ForEach([10, 20, 30, 45, 60, 90, 120], id: \.self) { s in Text("\(s) seconds").tag(UInt32(s)) }
                    if let v = settings?.clipboardClearSecs, v != 0, ![10, 20, 30, 45, 60, 90, 120].contains(Int(v)) {
                        Text("\(v) seconds").tag(v)
                    }
                }
                Text("Codes are marked as concealed so clipboard managers should not record them.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Section("General") {
                @Bindable var preferences = preferences
                VStack(alignment: .leading, spacing: 4) {
                    Toggle("Quit when the window is closed", isOn: $preferences.quitOnMainWindowClose)
                    Text("Otherwise Desktop 2FA keeps running in the menu bar.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }

            Section("Backup") {
                LabeledContent("Encrypted backup") {
                    HStack {
                        Button("Export…") { sheet = .exportBackup }
                        Button("Import…") { chooseBackup() }
                    }
                }
                Text("Backups are encrypted with a passphrase you choose (Argon2id + XChaCha20-Poly1305).")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Section("Vault") {
                LabeledContent("Location") {
                    Text(model.config.vaultURL.path).font(.caption).textSelection(.enabled).lineLimit(2)
                }
                if let id = model.engine.vaultId() {
                    LabeledContent("Vault ID") { Text(id).font(.caption.monospaced()).textSelection(.enabled) }
                }
                Button("Reset Vault…", role: .destructive) { sheet = .reset }
            }
            if let message {
                Text(message).font(.callout).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .disabled(model.busy != nil)
        .overlay(alignment: .bottom) { if let b = model.busy { BusyLabel(text: b).padding(8) } }
        .sheet(item: $sheet) { s in
            switch s {
            case .changeUnlock(let c):
                ChangeUnlockSheet(target: c) { message = $0; parkedGate = c.useKeychain ? nil : current.gate }
            case .vaultPassphrase: ChangeVaultPassphraseSheet { message = $0 }
            case .appPassword: ChangeAppPasswordSheet { message = $0 }
            case .exportBackup: ExportBackupSheet { message = $0 }
            case .importBackup(let data, let name): ImportBackupSheet(blob: data, fileName: name) { message = $0 }
            case .reset: ResetSheet()
            }
        }
        .onChange(of: model.lockGeneration) { sheet = nil }
        #if DEBUG
        .onAppear { debugSheet(DebugSnapshot.settingsSheet) }
        .onChange(of: DebugControl.shared.settingsSheetRequest) { debugSheet(DebugControl.shared.settingsSheet ?? "none") }
        #endif
    }

    #if DEBUG
    private func debugSheet(_ name: String?) {
        if name == "none" { sheet = nil; return }
        do {
            switch name {
            case "keychain-off": sheet = .changeUnlock(UnlockChoice(useKeychain: false, gate: current.gate))
            case "keychain-on": sheet = .changeUnlock(UnlockChoice(useKeychain: true, gate: current.gate))
            case "gate-none": sheet = .changeUnlock(UnlockChoice(useKeychain: true, gate: .none))
            case "gate-system": sheet = .changeUnlock(UnlockChoice(useKeychain: true, gate: .system))
            case "gate-app": sheet = .changeUnlock(UnlockChoice(useKeychain: true, gate: .appPassword))
            case "vaultpassphrase": sheet = .vaultPassphrase
            case "apppassword": sheet = .appPassword
            case "exportbackup": sheet = .exportBackup
            case "importbackup": sheet = .importBackup(Data(), "Desktop 2FA backup 2026-12-06.d2fabackup")
            case "reset": sheet = .reset
            default: break
            }
        }
    }
    #endif

    private func binding<T>(_ kp: WritableKeyPath<VaultSettingsDto, T>) -> Binding<T> where T: Equatable {
        Binding(
            get: { model.settings.map { $0[keyPath: kp] } ?? VaultSettingsDto(autoLockSecs: 0, clipboardClearSecs: 0, lockOnSleep: true)[keyPath: kp] },
            set: { v in
                guard var s = model.settings else { return }
                s[keyPath: kp] = v
                do { try model.updateSettings(s) } catch { message = ErrorText.message(for: error) }
            })
    }

    private func chooseBackup() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [UTType(filenameExtension: "d2fabackup") ?? .data, .data]
        panel.message = "Choose a Desktop 2FA encrypted backup"
        guard WindowActivation.runModal(panel) == .OK, let url = panel.url else { return }
        do {
            let data = try Data(contentsOf: url)
            sheet = .importBackup(data, url.lastPathComponent)
        } catch {
            message = "Could not read the backup file."
        }
    }
}

// MARK: - Sheets

private struct SheetScaffold<Content: View>: View {
    let title: String
    let actionTitle: String
    var destructive = false
    let canRun: Bool
    let error: String?
    let action: () -> Void
    @ViewBuilder let content: Content
    @Environment(\.dismiss) private var dismiss
    @Environment(VaultModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.headline)
            content
            if let b = model.busy { BusyLabel(text: b) }
            if let error { Text(error).foregroundStyle(.red).font(.callout).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(actionTitle, role: destructive ? .destructive : nil) { action() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canRun || model.busy != nil)
            }
        }
        .padding(20)
        .frame(width: 420)
    }
}

/// Confirms a change of how the vault opens. Asks for the current vault
/// passphrase when the change weakens protection or switches the gate, and for
/// a new app password when entering app-password mode (the engine enforces
/// both; `requirements(for:)` only decides which fields to show).
private struct ChangeUnlockSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let target: UnlockChoice
    let done: (String) -> Void
    @State private var vaultPassphrase = ""
    @State private var appPassword = ""
    @State private var appConfirm = ""
    @State private var error: String?

    private var req: UnlockChangeRequirements { model.requirements(for: target) }

    private var title: String {
        if !target.useKeychain { return "Stop using the keychain" }
        if model.unlockMode == .passphraseOnly { return "Use the system keychain" }
        return "When opening: \(PlatformText.gateTitle(target.gate, model.biometricKind))"
    }

    private var explanation: String {
        switch target.mode {
        case .passphraseOnly:
            "The vault key will be removed from your keychain. You'll type your vault passphrase every time you open the app."
        case .keystore:
            "The vault key is kept in \(PlatformText.keychainLong). Desktop 2FA asks for \(PlatformText.systemAuthName(model.biometricKind).lowercased()) each time it opens."
        case .keystoreAppPassword:
            "The vault key is kept in \(PlatformText.keychainLong). Desktop 2FA asks for a separate app password each time it opens. It is a lock on the app, not extra encryption."
        case .keystoreNoPrompt:
            "The vault key is kept in \(PlatformText.keychainLong) and Desktop 2FA opens without asking."
        }
    }

    private var canRun: Bool {
        (!req.vaultPassphrase || !vaultPassphrase.isEmpty)
            && (!req.newAppPassword
                || NewPassphraseFields.isValid(appPassword, appConfirm, minLength: NewPassphraseFields.appPasswordMinLength))
    }

    var body: some View {
        SheetScaffold(title: title, actionTitle: "Change", canRun: canRun, error: error, action: run) {
            Text(explanation).fixedSize(horizontal: false, vertical: true)
            if target.mode == .keystoreNoPrompt {
                Label("Anyone who can use this Mac while you're logged in can see your codes and export your secret keys.",
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if target.useKeychain && model.showsKeystoreWarning { KeystoreWarning() }
            if req.newAppPassword {
                NewPassphraseFields(passphrase: $appPassword, confirm: $appConfirm, label: "New app password",
                                    minLength: NewPassphraseFields.appPasswordMinLength)
            }
            if req.vaultPassphrase {
                Text("Enter your vault passphrase to confirm.").font(.callout)
                SecureField("Vault passphrase", text: $vaultPassphrase)
                    .textContentType(.password)
                    .onSubmit(run)
            }
        }
        .onDisappear { vaultPassphrase = ""; appPassword = ""; appConfirm = "" }
    }

    private func run() {
        guard canRun, model.busy == nil else { return }
        let (p, ap) = (vaultPassphrase, appPassword)
        vaultPassphrase = ""
        Task {
            do {
                try await model.changeUnlock(to: target, vaultPassphrase: p, newAppPassword: req.newAppPassword ? ap : nil)
                done(target.useKeychain
                     ? "When opening: \(PlatformText.gateTitle(target.gate, model.biometricKind))."
                     : "The keychain is no longer used.")
                dismiss()
            } catch { self.error = ErrorText.message(for: error) }
        }
    }
}

private struct ChangeVaultPassphraseSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let done: (String) -> Void
    @State private var current = ""
    @State private var passphrase = ""
    @State private var confirm = ""
    @State private var error: String?

    var body: some View {
        SheetScaffold(title: "Change vault passphrase", actionTitle: "Save",
                      canRun: !current.isEmpty && NewPassphraseFields.isValid(passphrase, confirm),
                      error: error, action: run) {
            SecureField("Current vault passphrase", text: $current).textContentType(.password)
            NewPassphraseFields(passphrase: $passphrase, confirm: $confirm, label: "New vault passphrase")
            Text("It can't be recovered if forgotten. Backups you exported keep their own passphrase.")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .onDisappear { current = ""; passphrase = ""; confirm = "" }
    }

    private func run() {
        let (c, p) = (current, passphrase)
        Task {
            do {
                try await model.changeVaultPassphrase(current: c, new: p)
                done("Vault passphrase changed.")
                dismiss()
            } catch { self.error = ErrorText.message(for: error) }
        }
    }
}

private struct ChangeAppPasswordSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let done: (String) -> Void
    @State private var vaultPassphrase = ""
    @State private var password = ""
    @State private var confirm = ""
    @State private var error: String?

    var body: some View {
        SheetScaffold(title: "Change app password", actionTitle: "Save",
                      canRun: !vaultPassphrase.isEmpty
                          && NewPassphraseFields.isValid(password, confirm, minLength: NewPassphraseFields.appPasswordMinLength),
                      error: error, action: run) {
            NewPassphraseFields(passphrase: $password, confirm: $confirm, label: "New app password",
                                minLength: NewPassphraseFields.appPasswordMinLength)
            Text("Enter your vault passphrase to confirm.").font(.callout)
            SecureField("Vault passphrase", text: $vaultPassphrase).textContentType(.password)
        }
        .onDisappear { vaultPassphrase = ""; password = ""; confirm = "" }
    }

    private func run() {
        let (v, p) = (vaultPassphrase, password)
        Task {
            do {
                try await model.changeAppPassword(vaultPassphrase: v, new: p)
                done("App password changed.")
                dismiss()
            } catch { self.error = ErrorText.message(for: error) }
        }
    }
}

private struct ExportBackupSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let done: (String) -> Void
    @State private var passphrase = ""
    @State private var confirm = ""
    @State private var error: String?

    var body: some View {
        SheetScaffold(title: "Export encrypted backup", actionTitle: "Export…",
                      canRun: NewPassphraseFields.isValid(passphrase, confirm), error: error, action: run) {
            Text("Choose a passphrase for the backup file. You'll need it to restore.")
            NewPassphraseFields(passphrase: $passphrase, confirm: $confirm, label: "Backup passphrase")
        }
        .onDisappear { passphrase = ""; confirm = "" }
    }

    private func run() {
        let panel = NSSavePanel()
        let stamp = Date().formatted(.iso8601.year().month().day())
        panel.nameFieldStringValue = "Desktop 2FA backup \(stamp).d2fabackup"
        guard WindowActivation.runModal(panel) == .OK, let url = panel.url else { return }
        let p = passphrase
        Task {
            do {
                let blob = try await model.exportBackup(passphrase: p)
                try blob.write(to: url, options: [.atomic])
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                done("Backup saved to \(url.lastPathComponent).")
                dismiss()
            } catch { self.error = ErrorText.message(for: error) }
        }
    }
}

private struct ImportBackupSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let blob: Data
    let fileName: String
    let done: (String) -> Void
    @State private var passphrase = ""
    @State private var error: String?

    var body: some View {
        SheetScaffold(title: "Import “\(fileName)”", actionTitle: "Import", canRun: !passphrase.isEmpty,
                      error: error, action: run) {
            Text("Accounts already in your vault are skipped.").foregroundStyle(.secondary)
            SecureField("Backup passphrase", text: $passphrase).onSubmit(run)
        }
        .onDisappear { passphrase = "" }
    }

    private func run() {
        guard !passphrase.isEmpty, model.busy == nil else { return }
        let p = passphrase
        passphrase = ""
        Task {
            do {
                let n = try await model.importBackup(blob, passphrase: p)
                done("Imported \(n) account\(n == 1 ? "" : "s") from the backup.")
                dismiss()
            } catch VaultError.CorruptedOrWrongKey {
                self.error = "Wrong passphrase, or the file is not a Desktop 2FA backup."
            } catch { self.error = ErrorText.message(for: error) }
        }
    }
}

private struct ResetSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var typed = ""
    @State private var error: String?
    static let phrase = "DELETE"

    var body: some View {
        SheetScaffold(title: "Reset vault", actionTitle: "Delete Vault", destructive: true,
                      canRun: typed == Self.phrase, error: error, action: run) {
            Label("This permanently deletes all accounts in this vault and its keychain key. Make sure you can sign in to your accounts another way, or have a backup.",
                  systemImage: "exclamationmark.octagon.fill")
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
            TextField("Type \(Self.phrase) to confirm", text: $typed)
        }
    }

    private func run() {
        Task {
            do {
                try await model.resetVault()
                dismiss()
            } catch { self.error = ErrorText.message(for: error) }
        }
    }
}
