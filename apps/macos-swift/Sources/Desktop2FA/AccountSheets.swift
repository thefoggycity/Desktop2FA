import AppKit
import Desktop2FAKit
import SwiftUI
import UniformTypeIdentifiers
import VaultFFI

struct AddAccountSheet: View {
    enum Mode: String, Hashable, CaseIterable {
        case manual = "Manual"
        case link = "Link"
        case qr = "QR Code"
    }

    @Environment(VaultModel.self) private var model
    @Environment(UIRouter.self) private var router
    @Environment(\.dismiss) private var dismiss
    @State private var mode: Mode
    @State private var error: String?

    // Manual entry
    @State private var issuer = ""
    @State private var label = ""
    @State private var secret = ""
    @State private var revealSecret = false
    @State private var otpType: OtpTypeDto = .totp
    @State private var algorithm: HashAlgorithmDto = .sha1
    @State private var digits: UInt8 = 6
    @State private var period: UInt32 = 30
    @State private var counter = "0"
    @State private var tags = ""
    // Link
    @State private var link = ""
    // QR
    @State private var dropTargeted = false

    init(initialMode: Mode) {
        _mode = State(initialValue: initialMode)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Picker("Method", selection: $mode) {
                ForEach(Mode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .onChange(of: mode) { error = nil }

            switch mode {
            case .manual: manualForm
            case .link: linkForm
            case .qr: qrForm
            }

            HStack {
                if let busy = model.busy { BusyLabel(text: busy) }
                if let error {
                    Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button("Cancel", role: .cancel) { close() }
                    .keyboardShortcut(.cancelAction)
                if mode != .qr {
                    Button("Add") { add() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!canAdd)
                }
            }
        }
        .padding(20)
        .frame(width: 520)
        .onDisappear { wipe() }
    }

    private var canAdd: Bool {
        switch mode {
        case .manual: !secret.trimmingCharacters(in: .whitespaces).isEmpty && !(issuer.isEmpty && label.isEmpty)
        case .link: !link.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .qr: false
        }
    }

    // MARK: manual

    private var manualForm: some View {
        Form {
            TextField("Issuer", text: $issuer, prompt: Text("e.g. GitHub"))
            // verbatim: a LocalizedStringKey would turn the address into a link.
            TextField("Account", text: $label, prompt: Text(verbatim: "e.g. alice@example.com"))
            HStack {
                // Monospaced value only; the row label keeps the form's font.
                Group {
                    if revealSecret {
                        TextField(text: $secret, prompt: Text("Base32, e.g. JBSW Y3DP EHPK 3PXP")) {
                            Text("Secret key").font(.body)
                        }
                    } else {
                        SecureField(text: $secret, prompt: Text("Base32 secret")) { Text("Secret key").font(.body) }
                    }
                }
                .font(.body.monospaced())
                Button { revealSecret.toggle() } label: {
                    Image(systemName: revealSecret ? "eye.slash" : "eye")
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(revealSecret ? "Hide secret" : "Show secret")
            }
            Picker("Type", selection: $otpType) {
                Text("Time-based (TOTP)").tag(OtpTypeDto.totp)
                Text("Counter-based (HOTP)").tag(OtpTypeDto.hotp)
                Text("Steam Guard").tag(OtpTypeDto.steam)
            }
            if otpType != .steam {
                Picker("Algorithm", selection: $algorithm) {
                    Text("SHA-1").tag(HashAlgorithmDto.sha1)
                    Text("SHA-256").tag(HashAlgorithmDto.sha256)
                    Text("SHA-512").tag(HashAlgorithmDto.sha512)
                    Text("SHA-224").tag(HashAlgorithmDto.sha224)
                    Text("SHA-384").tag(HashAlgorithmDto.sha384)
                }
                Picker("Digits", selection: $digits) {
                    ForEach([UInt8(6), 7, 8], id: \.self) { Text("\($0)").tag($0) }
                }
            }
            if otpType == .hotp {
                TextField("Counter", text: $counter)
            } else {
                Picker("Period", selection: $period) {
                    ForEach([UInt32(30), 60, 90], id: \.self) { Text("\($0) seconds").tag($0) }
                }
            }
            TextField("Tags", text: $tags, prompt: Text("Comma-separated, optional"))
        }
        .formStyle(.grouped)
        .frame(minHeight: 344)
    }

    // MARK: link

    private var linkForm: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Paste one or more otpauth:// or otpauth-migration:// (Google Authenticator export) links, one per line.")
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            TextEditor(text: $link)
                .font(.body.monospaced())
                .frame(height: 120)
                .scrollContentBackground(.hidden)
                .padding(4)
                .background(.background.secondary, in: RoundedRectangle(cornerRadius: 6))
                .accessibilityLabel("otpauth link")
            Button("Paste from Clipboard", systemImage: "doc.on.clipboard") {
                link = NSPasteboard.general.string(forType: .string) ?? ""
            }
        }
    }

    // MARK: QR

    private var qrForm: some View {
        VStack(spacing: 12) {
            VStack(spacing: 8) {
                Image(systemName: "qrcode.viewfinder").font(.system(size: 40, weight: .light))
                    .foregroundStyle(.secondary)
                Text("Drop an image with a QR code here").foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, minHeight: 140)
            .background(
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(dropTargeted ? Color.accentColor : Color.secondary.opacity(0.4),
                                  style: StrokeStyle(lineWidth: 2, dash: [6, 4]))
            )
            .onDrop(of: [.fileURL, .image], isTargeted: $dropTargeted) { providers in
                Task {
                    if let box = await DroppedImage.load(providers) { await importImage(box.image) }
                    else { error = "That doesn't look like an image." }
                }
                return true
            }
            .accessibilityElement(children: .combine)
            .accessibilityLabel("Drop zone for a QR code image")

            HStack {
                Button("Choose Image…", systemImage: "photo") { chooseImage() }
                Button("Paste Image", systemImage: "doc.on.clipboard") { pasteImage() }
                Button("Capture Screen Region…", systemImage: "rectangle.dashed") { captureRegion() }
            }
            .disabled(model.busy != nil)
            Text("Screen capture asks for Screen Recording permission the first time.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    // MARK: actions

    private func add() {
        error = nil
        do {
            switch mode {
            case .manual:
                let input = ManualAccountInput(
                    issuer: issuer.trimmingCharacters(in: .whitespaces),
                    label: label.trimmingCharacters(in: .whitespaces),
                    base32Secret: secret,
                    otpType: otpType,
                    algorithm: otpType == .steam ? .sha1 : algorithm,
                    digits: otpType == .steam ? 5 : digits,
                    period: otpType == .hotp ? 30 : period,
                    counter: UInt64(counter.trimmingCharacters(in: .whitespaces)) ?? 0,
                    tags: parseTags(tags))
                let a = try model.addManual(input)
                done("Added \(CodeFormat.title(a))")
            case .link:
                let added = try model.importURI(link)
                done("Added \(added.count) account\(added.count == 1 ? "" : "s")")
            case .qr:
                break
            }
        } catch {
            self.error = ErrorText.message(for: error)
        }
    }

    private func importImage(_ image: CGImage) async {
        error = nil
        do {
            let added = try await model.importQR(image)
            done("Added \(added.count) account\(added.count == 1 ? "" : "s")")
        } catch {
            self.error = ErrorText.message(for: error)
        }
    }

    private func chooseImage() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image]
        panel.allowsMultipleSelection = false
        panel.message = "Choose an image that contains a QR code"
        guard WindowActivation.runModal(panel) == .OK, let url = panel.url else { return }
        guard let img = QRImage.cgImage(contentsOf: url) else { error = "Could not read that image."; return }
        Task { await importImage(img) }
    }

    private func pasteImage() {
        guard let img = QRImage.imageFromPasteboard() else { error = "There is no image on the clipboard."; return }
        Task { await importImage(img) }
    }

    private func captureRegion() {
        error = nil
        Task {
            // Get our windows out of the way while the user selects a region.
            NSApp.hide(nil)
            let outcome = await ScreenRegionCapture.capture()
            NSApp.unhide(nil)
            WindowActivation.activate()
            switch outcome {
            case .cancelled:
                error = "No region was captured. If nothing happened, allow Desktop 2FA under System Settings › Privacy & Security › Screen Recording."
            case .failed(let msg):
                error = msg
            case .image(let box):
                await importImage(box.image)
                if error == ErrorText.message(for: VaultError.QrNotFound) {
                    error = "No QR code found in the captured region. If the capture only showed your desktop, allow Desktop 2FA under System Settings › Privacy & Security › Screen Recording."
                }
            }
        }
    }

    private func done(_ message: String) {
        wipe()
        router.show(toast: message)
        dismiss()
    }

    private func close() {
        wipe()
        dismiss()
    }

    private func wipe() {
        secret = ""
        link = ""
    }
}

func parseTags(_ s: String) -> [String] {
    s.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
}

struct EditAccountSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let account: AccountSummary
    @State private var issuer: String
    @State private var label: String
    @State private var tags: String
    @State private var pinned: Bool
    @State private var error: String?

    init(account: AccountSummary) {
        self.account = account
        _issuer = State(initialValue: account.issuer)
        _label = State(initialValue: account.label)
        _tags = State(initialValue: account.tags.joined(separator: ", "))
        _pinned = State(initialValue: account.pinned)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Edit Account").font(.headline)
            Form {
                TextField("Issuer", text: $issuer)
                TextField("Account", text: $label)
                TextField("Tags", text: $tags, prompt: Text("Comma-separated"))
                Toggle("Pin to top", isOn: $pinned)
                LabeledContent("Type", value: typeDescription)
            }
            .formStyle(.grouped)
            if let error { Text(error).foregroundStyle(.red).font(.callout) }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(issuer.trimmingCharacters(in: .whitespaces).isEmpty
                              && label.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 420)
    }

    private var typeDescription: String {
        let t: String = switch account.otpType {
        case .totp: "TOTP"
        case .hotp: "HOTP"
        case .steam: "Steam"
        }
        return account.otpType == .hotp
            ? "\(t), \(account.digits) digits" : "\(t), \(account.digits) digits, \(account.period) s"
    }

    private func save() {
        do {
            try model.update(account.id, issuer: issuer.trimmingCharacters(in: .whitespaces),
                             label: label.trimmingCharacters(in: .whitespaces), tags: parseTags(tags), pinned: pinned)
            dismiss()
        } catch {
            self.error = ErrorText.message(for: error)
        }
    }
}

/// Shows an account's otpauth:// URI and QR after re-authentication. The
/// secret is held only while the sheet is open (and dropped on lock).
struct ExportSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let account: AccountSummary
    @State private var uri: String?
    @State private var qr: CGImage?
    @State private var passphrase = ""
    @State private var error: String?
    @State private var inFlight = false

    private var passphraseOnly: Bool { model.unlockMode == .passphraseOnly }
    private var appPasswordMode: Bool { model.unlockMode == .keystoreAppPassword }
    private var noPrompt: Bool { model.unlockMode == .keystoreNoPrompt }
    private var needsField: Bool { passphraseOnly || appPasswordMode }
    private var fieldLabel: String { appPasswordMode ? "App password" : "Vault passphrase" }

    var body: some View {
        VStack(spacing: 14) {
            Text("Export \(CodeFormat.title(account))").font(.headline)
            if let uri {
                if let qr {
                    Image(decorative: qr, scale: 1)
                        .interpolation(.none)
                        .resizable()
                        .frame(width: 220, height: 220)
                        .accessibilityLabel("QR code containing the account's secret")
                }
                Text(uri)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .lineLimit(4)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                    .background(.background.secondary, in: RoundedRectangle(cornerRadius: 6))
                Label("Anyone who sees this QR code or link can generate your codes.",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange)
                HStack {
                    Button("Copy Link") {
                        let clear = model.settings?.clipboardClearSecs ?? 30
                        try? ConcealedPasteboard().copy(uri, clearAfter: TimeInterval(clear))
                    }
                    Spacer()
                    Button("Done") { close() }.keyboardShortcut(.defaultAction)
                }
            } else {
                Text(passphraseOnly
                     ? "Enter your vault passphrase to show this account's secret."
                     : appPasswordMode ? "Enter your app password to show this account's secret."
                     : noPrompt ? "Show this account's secret key as a link and QR code."
                     : "Authenticate to show this account's secret key as a link and QR code.")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                if needsField {
                    SecureField(fieldLabel, text: $passphrase)
                        .onSubmit { reveal() }
                        .frame(width: 260)
                }
                if let busy = model.busy { BusyLabel(text: busy) }
                if let error { Text(error).foregroundStyle(.red).font(.callout) }
                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel) { close() }.keyboardShortcut(.cancelAction)
                    Button(needsField || noPrompt ? "Show" : "Authenticate…") { reveal() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.busy != nil || (needsField && passphrase.isEmpty))
                }
            }
        }
        .padding(20)
        .frame(width: 420)
        .onDisappear { wipe() }
    }

    private func reveal() {
        guard !inFlight, uri == nil, !(needsField && passphrase.isEmpty) else { return }
        inFlight = true
        error = nil
        let auth: VaultModel.ExportAuth = passphraseOnly ? .passphrase(passphrase)
            : appPasswordMode ? .appPassword(passphrase) : .system
        passphrase = ""
        Task {
            defer { inFlight = false }
            do {
                let u = try await model.exportURI(account.id, auth: auth)
                uri = u
                qr = QRImage.makeQR(u)
            } catch {
                self.error = ErrorText.message(for: error)
            }
        }
    }

    private func wipe() {
        uri = nil
        qr = nil
        passphrase = ""
    }

    private func close() {
        wipe()
        dismiss()
    }
}
