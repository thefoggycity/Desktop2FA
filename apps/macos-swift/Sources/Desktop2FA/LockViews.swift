import Desktop2FAKit
import SwiftUI
import VaultFFI

/// Locked state, per mode:
/// * system authentication: Unlock button (Touch ID / login password)
/// * app password: password field + Unlock (throttled after wrong attempts)
/// * don't ask: unlocks automatically when shown; Unlock button as fallback
/// * keychain off: vault passphrase field
/// Every keychain mode also offers "Use vault passphrase instead", which can
/// re-save a missing keychain item.
struct UnlockView: View {
    @Environment(VaultModel.self) private var model
    var compact = false

    @State private var passphrase = ""
    @State private var appPassword = ""
    @State private var usePassphrase = false
    @State private var rebind = false
    @State private var error: String?
    @State private var inFlight = false
    @FocusState private var focus: Field?
    enum Field { case passphrase, appPassword }

    private var mode: UnlockMode? { model.unlockMode }
    private var passphraseOnly: Bool { mode == .passphraseOnly }
    private var noPrompt: Bool { mode == .keystoreNoPrompt }
    private var appPasswordMode: Bool { mode == .keystoreAppPassword }
    private var shownError: String? { error ?? model.autoUnlockError }
    private var showPassphraseForm: Bool {
        passphraseOnly || (model.hasVaultPassphrase && (usePassphrase || model.keychainKeyMissing))
    }

    var body: some View {
        VStack(spacing: compact ? 10 : 14) {
            Image(systemName: "lock.shield")
                .font(.system(size: compact ? 30 : 44, weight: .light))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text("Desktop 2FA is locked").font(compact ? .headline : .title2.weight(.semibold))

            if passphraseOnly {
                passphraseForm(rebind: false)
            } else if model.keychainKeyMissing {
                Text(model.hasVaultPassphrase
                     ? "The vault key is missing from your keychain. Enter your vault passphrase to restore it."
                     : "The vault key is missing from your keychain, and this vault has no vault passphrase.")
                    .font(.callout).foregroundStyle(.orange).multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                if model.hasVaultPassphrase { passphraseForm(rebind: true) }
            } else if showPassphraseForm {
                passphraseForm(rebind: true)
            } else if noPrompt && model.autoUnlocking {
                EmptyView()  // automatic unlock in progress: only the busy label below
            } else if appPasswordMode {
                appPasswordForm
            } else {
                systemButton
            }

            if let busy = model.busy { BusyLabel(text: busy) }
            if let shownError, !(model.keychainKeyMissing && shownError == ErrorText.message(for: SecurityError.NotFound)) {
                Text(shownError).font(.callout).foregroundStyle(.red).multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isStaticText)
            }

            if !passphraseOnly && !model.keychainKeyMissing && model.hasVaultPassphrase {
                Button(usePassphrase ? backTitle : "Use vault passphrase instead") {
                    usePassphrase.toggle()
                    error = nil
                    focus = usePassphrase ? .passphrase : (appPasswordMode ? .appPassword : nil)
                }
                .buttonStyle(.link)
                .padding(.top, 2)
            }
        }
        .padding(compact ? 16 : 32)
        .frame(maxWidth: 380)
        .onAppear {
            rebind = model.keychainKeyMissing
            if passphraseOnly { focus = .passphrase } else if appPasswordMode { focus = .appPassword }
            #if DEBUG
            if DebugSnapshot.usePassphrase || DebugControl.shared.usePassphrase { usePassphrase = true }
            #endif
        }
        #if DEBUG
        .onChange(of: DebugControl.shared.usePassphrase) { _, v in usePassphrase = v }
        #endif
        .onChange(of: model.keychainKeyMissing) { _, missing in if missing { rebind = true } }
        .onDisappear { passphrase = ""; appPassword = "" }
    }

    private var backTitle: String {
        appPasswordMode ? "Use app password instead"
            : noPrompt ? "Unlock without a passphrase"
            : "Use \(model.biometricKind == .touchId ? "Touch ID" : "login password") instead"
    }

    private var systemButton: some View {
        VStack(spacing: 6) {
            Button {
                unlockSystem()
            } label: {
                Label(noPrompt ? "Unlock" : model.biometricKind.unlockTitle,
                      systemImage: noPrompt ? "lock.open" : model.biometricKind.symbol)
                    .frame(minWidth: 180)
            }
            .controlSize(.large)
            .buttonStyle(.borderedProminent)
            .keyboardShortcut(showPassphraseForm ? nil : .defaultAction)
            .disabled(model.busy != nil || (!noPrompt && !model.systemAuthAvailable))

            if !noPrompt && !model.systemAuthAvailable {
                Text("Touch ID and password authentication are unavailable.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private var appPasswordForm: some View {
        let wait = waitSeconds
        return VStack(spacing: 8) {
            SecureField("App password", text: $appPassword)
                .textContentType(.password)
                .focused($focus, equals: .appPassword)
                .onSubmit { unlockAppPassword() }
                .frame(width: 260)
            Button {
                unlockAppPassword()
            } label: {
                Text("Unlock").frame(minWidth: 120)
            }
            .controlSize(.large)
            .buttonStyle(.borderedProminent)
            .disabled(appPassword.isEmpty || model.busy != nil || inFlight || wait > 0)
            if wait > 0 {
                Text("Too many wrong attempts. Try again in \(wait) s.")
                    .font(.caption).foregroundStyle(.secondary)
                    .monospacedDigit()
            }
        }
    }

    /// Whole seconds until another app-password attempt (re-read every tick via `model.now`).
    private var waitSeconds: Int {
        _ = model.now
        return Int(model.appPasswordWait().rounded(.up))
    }

    @ViewBuilder
    private func passphraseForm(rebind showRebind: Bool) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            SecureField("Vault passphrase", text: $passphrase)
                .textContentType(.password)
                .focused($focus, equals: .passphrase)
                .onSubmit { unlockPassphrase() }
                .frame(width: 260)
            if showRebind {
                Toggle("Save the key in my keychain again", isOn: $rebind)
                    .font(.callout)
                    .help("Use this if the keychain item was deleted or this is a new Mac.")
            }
            // Return in the field submits (no default-button shortcut, so it can't fire twice).
            Button(passphraseOnly ? "Unlock" : "Unlock with Passphrase") { unlockPassphrase() }
                .disabled(passphrase.isEmpty || model.busy != nil || inFlight)
        }
    }

    private func unlockSystem() {
        guard !inFlight else { return }
        inFlight = true
        error = nil
        Task {
            defer { inFlight = false }
            do { try await model.unlockWithSystem() } catch { self.error = ErrorText.message(for: error) }
        }
    }

    private func unlockAppPassword() {
        guard !appPassword.isEmpty, model.busy == nil, !inFlight, waitSeconds == 0 else { return }
        inFlight = true
        error = nil
        let p = appPassword
        appPassword = ""
        Task {
            defer { inFlight = false }
            do { try await model.unlockWithAppPassword(p) } catch {
                self.error = ErrorText.message(for: error)
                focus = .appPassword
            }
        }
    }

    private func unlockPassphrase() {
        guard !passphrase.isEmpty, model.busy == nil, !inFlight else { return }
        inFlight = true
        error = nil
        let p = passphrase
        let doRebind = !passphraseOnly && rebind
        Task {
            defer { inFlight = false }
            do {
                try await model.unlockWithPassphrase(p, rebindKeychain: doRebind)
                passphrase = ""
            } catch {
                self.error = ErrorText.message(for: error)
                passphrase = ""
                focus = .passphrase
            }
        }
    }
}

/// First run: the vault passphrase, then how the vault opens.
struct SetupView: View {
    @Environment(VaultModel.self) private var model

    @State private var choice = UnlockChoice(useKeychain: true, gate: .system)
    @State private var passphrase = ""
    @State private var confirm = ""
    @State private var appPassword = ""
    @State private var appConfirm = ""
    @State private var error: String?

    private var needsAppPassword: Bool { choice.mode == .keystoreAppPassword }

    private var canCreate: Bool {
        guard model.busy == nil, NewPassphraseFields.isValid(passphrase, confirm) else { return false }
        if choice.mode == .keystore && !model.systemAuthAvailable { return false }
        if needsAppPassword {
            return NewPassphraseFields.isValid(appPassword, appConfirm, minLength: NewPassphraseFields.appPasswordMinLength)
        }
        return true
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 12) {
                    Image(systemName: "lock.shield.fill").font(.system(size: 40)).foregroundStyle(.tint)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading) {
                        Text("Set up Desktop 2FA").font(.title.weight(.semibold))
                        Text("Your codes are stored encrypted on this Mac.")
                            .foregroundStyle(.secondary)
                    }
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 8) {
                        NewPassphraseFields(passphrase: $passphrase, confirm: $confirm)
                        Text("It's the key to your vault and can't be recovered if forgotten. Keep an encrypted backup, and remember it.")
                            .font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .help(PlatformText.vaultPassphraseHelp)
                } label: {
                    Text("Vault passphrase").font(.headline)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        Toggle(PlatformText.keychainSwitch, isOn: $choice.useKeychain)
                            .help(PlatformText.keychainHelp)
                        if model.showsKeystoreWarning { KeystoreWarning() }
                        VStack(alignment: .leading, spacing: 6) {
                            Text(PlatformText.gateGroupTitle)
                                .foregroundStyle(choice.useKeychain ? .primary : .secondary)
                            OpenGatePicker(selection: $choice.gate, kind: model.biometricKind)
                                .padding(.leading, 2)
                            if choice.gate == .appPassword {
                                VStack(alignment: .leading, spacing: 6) {
                                    NewPassphraseFields(passphrase: $appPassword, confirm: $appConfirm,
                                                        label: "App password",
                                                        minLength: NewPassphraseFields.appPasswordMinLength)
                                }
                                .padding(.leading, 20)
                                .frame(maxWidth: 320, alignment: .leading)
                            }
                        }
                        .disabled(!choice.useKeychain)
                        if !choice.useKeychain {
                            Text("Nothing is stored in the keychain; you type the vault passphrase every time.")
                                .font(.caption).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                } label: {
                    HStack(spacing: 6) {
                        Text("Unlocking").font(.headline)
                        UnlockHelpButton()
                    }
                }

                HStack {
                    if let busy = model.busy { BusyLabel(text: busy) }
                    if let error { Text(error).foregroundStyle(.red).font(.callout) }
                    Spacer()
                    Button("Create Vault") { create() }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!canCreate)
                }
                if model.config.isOverridden {
                    Text("Vault: \(model.config.vaultURL.path)").font(.caption).foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .padding(28)
            .frame(maxWidth: 560)
            .frame(maxWidth: .infinity)
        }
        .onAppear {
            choice = .defaultChoice(systemAuth: model.biometricKind)
            #if DEBUG
            if let c = DebugSnapshot.setupChoice ?? DebugControl.shared.setupChoice { choice = c }
            #endif
        }
        #if DEBUG
        .onChange(of: DebugControl.shared.setupChoice) { _, c in if let c { choice = c } }
        #endif
        .onChange(of: choice.gate) { appPassword = ""; appConfirm = "" }
        .onChange(of: model.biometricKind) { _, kind in
            if choice.gate == .system && !PlatformText.systemAuthAvailable(kind) { choice.gate = .appPassword }
        }
    }

    private func create() {
        guard canCreate else { return }
        error = nil
        let (p, c, ap) = (passphrase, choice, appPassword)
        Task {
            do {
                try await model.setup(vaultPassphrase: p, choice: c, appPassword: ap)
                passphrase = ""; confirm = ""; appPassword = ""; appConfirm = ""
            } catch {
                self.error = ErrorText.message(for: error)
            }
        }
    }
}

/// Shown instead of the accounts while an old vault has no vault passphrase.
struct NeedsPassphrasePlaceholder: View {
    var body: some View {
        ContentUnavailableView("Set a vault passphrase", systemImage: "key.horizontal",
                               description: Text("Your codes appear once the vault has a passphrase."))
    }
}

/// Blocking sheet after unlocking a vault that has no vault passphrase (made
/// by an older build). The only other way out is Lock.
struct SetVaultPassphraseSheet: View {
    @Environment(VaultModel.self) private var model
    @State private var passphrase = ""
    @State private var confirm = ""
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Set a vault passphrase", systemImage: "key.horizontal.fill").font(.headline)
            Text("This vault was created without a passphrase. A vault passphrase is now required: it can always open your vault, on this or any Mac, even if the keychain item is lost.")
                .fixedSize(horizontal: false, vertical: true)
            NewPassphraseFields(passphrase: $passphrase, confirm: $confirm)
            Text("It's the key to your vault and can't be recovered if forgotten. Keep an encrypted backup, and remember it.")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if model.unlockMode == .keystore {
                Text("You'll confirm with \(model.biometricKind == .touchId ? "Touch ID or your login password" : "your login password").")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if let b = model.busy { BusyLabel(text: b) }
            if let error { Text(error).foregroundStyle(.red).font(.callout).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Button("Lock") { model.lock() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Save Passphrase") { save() }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(!NewPassphraseFields.isValid(passphrase, confirm) || model.busy != nil)
            }
        }
        .padding(20)
        .frame(width: 440)
        .interactiveDismissDisabled()
        .onDisappear { passphrase = ""; confirm = "" }
    }

    private func save() {
        let p = passphrase
        error = nil
        Task {
            do {
                try await model.setVaultPassphrase(p)
                passphrase = ""; confirm = ""
            } catch { self.error = ErrorText.message(for: error) }
        }
    }
}
