import AppKit
import Desktop2FAKit
import SwiftUI
import UniformTypeIdentifiers
import VaultFFI

/// Selective import (like Watch2FA): choose a file → preview with checkboxes →
/// import the selected tokens. Duplicates are marked and unselected. The staged
/// import is always cancelled when the sheet goes away without importing.
struct ImportSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(UIRouter.self) private var router
    @Environment(\.dismiss) private var dismiss

    enum Step: Equatable {
        case choose
        case password(wrong: Bool)
        case preview
    }

    @State private var step: Step = .choose
    @State private var fileName = ""
    @State private var password = ""
    @State private var error: String?
    @State private var committed = false
    @FocusState private var passwordFocused: Bool

    static let maxFileSize = 10 * 1024 * 1024

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Import Accounts").font(.headline)
            switch step {
            case .choose: chooseView
            case .password(let wrong): passwordView(wrong: wrong)
            case .preview: previewView
            }
            if let busy = model.busy { BusyLabel(text: busy) }
            if let error {
                Text(error).foregroundStyle(.red).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            footer
        }
        .padding(20)
        .frame(width: 520)
        .onAppear { if step == .choose { DispatchQueue.main.async { chooseFile() } } }
        .onDisappear {
            if !committed { model.cancelImport() }
            password = ""
        }
        // Locking discards the staged import; close.
        .onChange(of: model.importSession == nil) { _, isNil in
            if isNil && step == .preview && !committed { dismiss() }
        }
    }

    private var chooseView: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Import a 2FAS backup (.2fas, optionally password protected) or a text file with otpauth:// or otpauth-migration:// links, one per line.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Button("Choose File…", systemImage: "doc") { chooseFile() }
        }
    }

    private func passwordView(wrong: Bool) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("“\(fileName)” is password protected.").foregroundStyle(.secondary)
            SecureField("Backup password", text: $password)
                .focused($passwordFocused)
                .onSubmit { submitPassword() }
                .onAppear { passwordFocused = true }
            if wrong { Text("Wrong password. Try again.").foregroundStyle(.red).font(.callout) }
        }
    }

    @ViewBuilder
    private var previewView: some View {
        if let s = model.importSession {
            HStack {
                Text("\(s.candidates.count) account\(s.candidates.count == 1 ? "" : "s") in “\(s.fileName)”")
                    .foregroundStyle(.secondary)
                Spacer()
                Toggle("Select all", isOn: Binding(
                    get: { s.selectableCount > 0 && s.selected.count == s.selectableCount },
                    set: { model.setImportSelectAll($0) }))
                    .toggleStyle(.checkbox)
                    .disabled(s.selectableCount == 0)
            }
            List {
                ForEach(s.candidates, id: \.index) { c in
                    Toggle(isOn: Binding(
                        get: { model.importSession?.selected.contains(c.index) ?? false },
                        set: { model.setImportSelection(c.index, $0) })
                    ) {
                        HStack {
                            VStack(alignment: .leading) {
                                Text(c.issuer.isEmpty ? (c.label.isEmpty ? "Untitled" : c.label) : c.issuer)
                                if !c.issuer.isEmpty && !c.label.isEmpty {
                                    Text(c.label).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            if c.duplicate {
                                Text("Already in vault")
                                    .font(.caption).padding(.horizontal, 6).padding(.vertical, 2)
                                    .background(.orange.opacity(0.2), in: Capsule())
                            }
                            Text(describe(c)).font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.checkbox)
                    .disabled(c.duplicate)
                }
            }
            .frame(minHeight: 240)
        }
    }

    private var footer: some View {
        HStack {
            Spacer()
            Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
            switch step {
            case .choose:
                EmptyView()
            case .password:
                Button("Continue") { submitPassword() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(password.isEmpty || model.busy != nil)
            case .preview:
                let n = model.importSession?.selected.count ?? 0
                Button("Import \(n)") { commit() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(n == 0)
            }
        }
    }

    private func describe(_ c: ImportCandidate) -> String {
        switch c.otpType {
        case .hotp: "HOTP · \(c.digits)"
        case .steam: "Steam"
        case .totp: "TOTP · \(c.digits) · \(c.period)s"
        }
    }

    private func chooseFile() {
        error = nil
        guard let url = pickFile() else {
            if step == .choose && model.importSession == nil { dismiss() }
            return
        }
        do {
            let size = (try url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            guard size <= Self.maxFileSize else { throw AppError("That file is too large to be an authenticator backup.") }
            let data = try Data(contentsOf: url)
            guard let text = String(data: data, encoding: .utf8) else { throw AppError("The file is not UTF-8 text.") }
            fileName = url.lastPathComponent
            stage(text)
        } catch {
            self.error = ErrorText.message(for: error)
        }
    }

    private func pickFile() -> URL? {
        #if DEBUG
        if let url = DebugSnapshot.importFile { return url }
        #endif
        let panel = NSOpenPanel()
        var types: [UTType] = [.json, .plainText, .text]
        if let t = UTType(filenameExtension: "2fas") { types.insert(t, at: 0) }
        panel.allowedContentTypes = types
        panel.allowsOtherFileTypes = true
        panel.allowsMultipleSelection = false
        panel.message = "Choose a 2FAS backup or a text file with otpauth:// links"
        guard WindowActivation.runModal(panel) == .OK else { return nil }
        return panel.url
    }

    private func stage(_ text: String) {
        Task {
            do {
                switch try await model.stageImport(content: text, fileName: fileName, password: nil) {
                case .staged: step = .preview
                case .needsPassword: step = .password(wrong: false)
                case .wrongPassword: step = .password(wrong: true)
                }
            } catch {
                self.error = ErrorText.message(for: error)
                step = .choose
            }
        }
    }

    private func submitPassword() {
        guard !password.isEmpty else { return }
        let p = password
        password = ""
        error = nil
        Task {
            do {
                switch try await model.submitImportPassword(p, fileName: fileName) {
                case .staged: step = .preview
                case .needsPassword: step = .password(wrong: false)
                case .wrongPassword: step = .password(wrong: true); passwordFocused = true
                }
            } catch {
                self.error = ErrorText.message(for: error)
            }
        }
    }

    private func commit() {
        do {
            let n = try model.commitImport()
            committed = true
            router.show(toast: "Imported \(n) account\(n == 1 ? "" : "s")")
            dismiss()
        } catch {
            self.error = ErrorText.message(for: error)
        }
    }
}
