import Desktop2FAKit
import SwiftUI
import UniformTypeIdentifiers
import VaultFFI

struct MainWindow: View {
    @Environment(VaultModel.self) private var model
    @Environment(UIRouter.self) private var router

    var body: some View {
        @Bindable var model = model
        @Bindable var router = router
        Group {
            if let err = model.startupError {
                ContentUnavailableView("Can't open the vault", systemImage: "exclamationmark.triangle", description: Text(err))
            } else {
                switch model.status {
                case .uninitialized: SetupView()
                case .locked: UnlockView().frame(maxWidth: .infinity, maxHeight: .infinity)
                case .unlocked:
                    if model.needsVaultPassphrase {
                        // Blocking: nothing else until a vault passphrase exists (or Lock).
                        NeedsPassphrasePlaceholder()
                            .sheet(isPresented: .constant(true)) { SetVaultPassphraseSheet() }
                    } else {
                        AccountsView()
                    }
                }
            }
        }
        .frame(minWidth: 520, minHeight: 380)
        .background(.background)
        // No-prompt mode: unlock silently when the window is shown (not on every
        // status change, so an idle/sleep lock does not immediately undo itself).
        .onAppear { model.requestAutoUnlock() }
        .sheet(item: $router.sheet) { sheet in
            switch sheet {
            case .add(let mode): AddAccountSheet(initialMode: mode)
            case .importFile: ImportSheet()
            case .edit(let a): EditAccountSheet(account: a)
            case .export(let a): ExportSheet(account: a)
            }
        }
        // Any lock closes every sheet (they may show secrets or staged data).
        .onChange(of: model.lockGeneration) { router.sheet = nil }
        .onChange(of: model.status) { _, s in if s != .unlocked { router.sheet = nil } }
        .alert("Desktop 2FA", isPresented: Binding(
            get: { model.alertMessage != nil },
            set: { if !$0 { model.alertMessage = nil } })
        ) {
            Button("OK") { model.alertMessage = nil }
        } message: {
            Text(model.alertMessage ?? "")
        }
        .overlay(alignment: .bottom) {
            if let toast = router.toast {
                Text(toast)
                    .font(.callout.weight(.medium))
                    .padding(.horizontal, 14).padding(.vertical, 8)
                    .background(.regularMaterial, in: Capsule())
                    .padding(.bottom, 16)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                    .accessibilityAddTraits(.isStaticText)
            }
        }
        .animation(.easeOut(duration: 0.2), value: router.toast)
    }
}

struct AccountsView: View {
    @Environment(VaultModel.self) private var model
    @Environment(UIRouter.self) private var router
    @State private var query = ""
    @State private var selection: String?
    @State private var pendingDelete: AccountSummary?
    @State private var dropTargeted = false
    @FocusState private var searchFocused: Bool

    private var items: [AccountCodeView] { AccountFilter.filter(model.codes, query: query) }

    var body: some View {
        decorated
            .confirmationDialog(deleteTitle, isPresented: deletePresented, presenting: pendingDelete) { a in
                Button("Delete", role: .destructive) {
                    do { try model.delete(a.id) } catch { model.report(error) }
                    pendingDelete = nil
                }
            } message: { _ in
                Text("Make sure two-factor authentication is turned off for this account or that you have another way to sign in. This can't be undone.")
            }
            .navigationTitle("Desktop 2FA")
            .navigationSubtitle(subtitle)
    }

    private var subtitle: String {
        let n = model.codes.count
        return n == 1 ? "1 account" : "\(n) accounts"
    }

    private var deleteTitle: String {
        "Delete \(pendingDelete.map(CodeFormat.title) ?? "account")?"
    }

    private var deletePresented: Binding<Bool> {
        Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } })
    }

    private var list: some View {
        List(selection: $selection) {
            ForEach(items, id: \.account.id) { item in
                CodeRow(item: item) { copy(item.account.id) }
                    .tag(item.account.id)
            }
            .onMove(perform: moveAction)
        }
        .listStyle(.inset(alternatesRowBackgrounds: false))
        .contextMenu(forSelectionType: String.self, menu: contextItems, primaryAction: primaryAction)
    }

    private var moveAction: ((IndexSet, Int) -> Void)? {
        guard query.isEmpty else { return nil }
        return { source, destination in move(from: source, to: destination) }
    }

    @ViewBuilder
    private func contextItems(_ ids: Set<String>) -> some View {
        if let id = ids.first, let item = model.codes.first(where: { $0.account.id == id }) {
            menu(for: item.account)
        }
    }

    /// Double-click or Return on the selection copies the code.
    private func primaryAction(_ ids: Set<String>) {
        if let id = ids.first { copy(id) }
    }

    private var searchableList: some View {
        list
            .searchable(text: $query, placement: .toolbar, prompt: "Search accounts")
            .searchFocused($searchFocused)
            .onChange(of: router.searchFocusRequest) { searchFocused = true }
            .onChange(of: query) { model.noteActivity() }
    }

    @ViewBuilder
    private var emptyOverlay: some View {
        if model.codes.isEmpty {
            ContentUnavailableView {
                Label("No accounts yet", systemImage: "key.viewfinder")
            } description: {
                Text("Add an account manually, paste an otpauth:// link, scan a QR code, or import a 2FAS backup. You can also drop a QR image here.")
            } actions: {
                Button("Add Account…") { router.sheet = .add(.manual) }
                Button("Import from File…") { router.sheet = .importFile }
            }
        } else if items.isEmpty {
            ContentUnavailableView.search(text: query)
        }
    }

    @ViewBuilder
    private var dropOverlay: some View {
        if dropTargeted {
            RoundedRectangle(cornerRadius: 10).strokeBorder(Color.accentColor, lineWidth: 3).padding(4)
                .allowsHitTesting(false)
        }
    }

    private var decorated: some View {
        searchableList
            .overlay { emptyOverlay }
            .overlay { dropOverlay }
            .onDrop(of: [.fileURL, .image], isTargeted: $dropTargeted) { providers in
                Task { await importDropped(providers) }
                return true
            }
            .toolbar { toolbarContent }
    }

    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Menu {
                Button("Enter Manually…", systemImage: "keyboard") { router.sheet = .add(.manual) }
                Button("Paste otpauth:// Link…", systemImage: "link") { router.sheet = .add(.link) }
                Button("Scan QR Code…", systemImage: "qrcode.viewfinder") { router.sheet = .add(.qr) }
                Divider()
                Button("Import from File…", systemImage: "square.and.arrow.down") { router.sheet = .importFile }
            } label: {
                Label("Add", systemImage: "plus")
            } primaryAction: {
                router.sheet = .add(.manual)
            }
            .help("Add an account")

            Button { model.lock() } label: { Label("Lock", systemImage: "lock") }
                .help("Lock (⌘L)")
        }
    }

    @ViewBuilder
    private func menu(for a: AccountSummary) -> some View {
        Button("Copy Code") { copy(a.id) }
        Button(a.pinned ? "Unpin" : "Pin to Top") {
            do { try model.setPinned(a.id, !a.pinned) } catch { model.report(error) }
        }
        Button("Edit…") { router.sheet = .edit(a) }
        Button("Export…") { router.sheet = .export(a) }
        Divider()
        Button("Delete…", role: .destructive) { pendingDelete = a }
    }

    private func copy(_ id: String) {
        do { try model.copy(id) } catch { model.report(error) }
    }

    private func move(from source: IndexSet, to destination: Int) {
        var ids = items.map(\.account.id)
        ids.move(fromOffsets: source, toOffset: destination)
        do { try model.reorder(ids) } catch { model.report(error) }
    }

    private func importDropped(_ providers: [NSItemProvider]) async {
        guard let box = await DroppedImage.load(providers) else {
            model.report(AppError("Drop an image file containing a QR code."))
            return
        }
        do {
            let added = try await model.importQR(box.image)
            router.show(toast: "Added \(added.count) account\(added.count == 1 ? "" : "s")")
        } catch { model.report(error) }
    }
}

/// Loads the first image from dropped item providers.
enum DroppedImage {
    @MainActor static func load(_ providers: [NSItemProvider]) async -> ScreenRegionCapture.CGImageBox? {
        for p in providers {
            if p.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
                let url: URL? = await withCheckedContinuation { cont in
                    _ = p.loadObject(ofClass: URL.self) { url, _ in cont.resume(returning: url) }
                }
                if let url, let img = QRImage.cgImage(contentsOf: url) { return box(img) }
            }
            if p.hasItemConformingToTypeIdentifier(UTType.image.identifier) {
                let data: Data? = await withCheckedContinuation { cont in
                    _ = p.loadDataRepresentation(forTypeIdentifier: UTType.image.identifier) { d, _ in
                        cont.resume(returning: d)
                    }
                }
                if let data, let img = QRImage.cgImage(data: data) { return box(img) }
            }
        }
        return nil
    }

    static func box(_ img: CGImage) -> ScreenRegionCapture.CGImageBox {
        ScreenRegionCapture.CGImageBox(img)
    }
}
