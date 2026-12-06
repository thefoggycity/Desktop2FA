import AppKit
import Desktop2FAKit
import SwiftUI
import VaultFFI

/// Quick panel shown from the menu bar icon: search, codes, copy.
struct MenuBarPanel: View {
    @Environment(VaultModel.self) private var model
    @Environment(UIRouter.self) private var router
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings
    @State private var query = ""
    @State private var selectedIndex = 0
    @FocusState private var searchFocused: Bool

    private var items: [AccountCodeView] { AccountFilter.filter(model.codes, query: query) }

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            Group {
                switch model.status {
                case .unlocked:
                    if model.needsVaultPassphrase { needsPassphrase } else { codeList }
                case .locked: UnlockView(compact: true).frame(maxWidth: .infinity, maxHeight: .infinity)
                case .uninitialized: setupPrompt
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            footer
        }
        .frame(width: 360, height: 460)
        .onAppear {
            router.openMainWindow = { [openWindow] in openWindow(id: WindowID.main) }
            selectedIndex = 0
            model.requestAutoUnlock()  // no-prompt mode: unlock silently each time the panel opens
            // Focus the search field each time the panel opens.
            DispatchQueue.main.async { searchFocused = model.status == .unlocked }
        }
        .onDisappear { query = "" }
    }

    private var header: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
            TextField("Search", text: $query)
                .textFieldStyle(.plain)
                .focused($searchFocused)
                .disabled(!model.isReady)
                .onSubmit { copySelected() }
                .onKeyPress(.downArrow) { move(1); return .handled }
                .onKeyPress(.upArrow) { move(-1); return .handled }
                .onChange(of: query) { selectedIndex = 0; model.noteActivity() }
                .accessibilityLabel("Search accounts")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
    }

    private var codeList: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 2) {
                    ForEach(Array(items.enumerated()), id: \.element.account.id) { idx, item in
                        CodeRow(item: item, compact: true) { copy(item.account.id, index: idx) }
                            .padding(.horizontal, 8)
                            .background(
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(idx == selectedIndex ? Color.accentColor.opacity(0.18) : .clear)
                            )
                            .onTapGesture { copy(item.account.id, index: idx) }
                            .id(item.account.id)
                    }
                }
                .padding(6)
            }
            .overlay {
                if model.codes.isEmpty {
                    ContentUnavailableView {
                        Label("No accounts", systemImage: "key.viewfinder")
                    } description: {
                        Text("Add accounts in the Desktop 2FA window.")
                    }
                } else if items.isEmpty {
                    ContentUnavailableView.search(text: query)
                }
            }
            .onChange(of: selectedIndex) { _, i in
                if items.indices.contains(i) { proxy.scrollTo(items[i].account.id) }
            }
        }
    }

    private var needsPassphrase: some View {
        VStack(spacing: 12) {
            Image(systemName: "key.horizontal").font(.system(size: 32, weight: .light)).foregroundStyle(.secondary)
            Text("Set a vault passphrase").font(.headline)
            Text("This vault needs a vault passphrase before your codes are shown.")
                .font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
            HStack {
                Button("Lock") { model.lock() }
                Button("Set Passphrase…") { openMain() }.buttonStyle(.borderedProminent)
            }
        }
        .padding()
    }

    private var setupPrompt: some View {
        VStack(spacing: 12) {
            Image(systemName: "lock.shield").font(.system(size: 32, weight: .light)).foregroundStyle(.secondary)
            Text("Desktop 2FA isn't set up yet.").font(.headline)
            Button("Set Up…") { openMain() }.buttonStyle(.borderedProminent)
        }
    }

    /// Everything the Dock icon and the app menu used to offer (the app is menu bar only).
    private var footer: some View {
        HStack(spacing: 12) {
            Button { openMain() } label: { Label("Open Desktop 2FA", systemImage: "macwindow") }
                .labelStyle(.titleAndIcon)
                .help("Open the Desktop 2FA window")
                .accessibilityLabel("Open Desktop 2FA window")
            Spacer()
            if model.status == .unlocked {
                Button { model.lock() } label: { Image(systemName: "lock") }
                    .help("Lock")
                    .accessibilityLabel("Lock")
            }
            Button { WindowActivation.showSettings { openSettings() } } label: { Image(systemName: "gearshape") }
                .help("Settings…")
                .accessibilityLabel("Settings")
            Button { NSApp.terminate(nil) } label: { Image(systemName: "power") }
                .help("Quit Desktop 2FA")
                .accessibilityLabel("Quit Desktop 2FA")
        }
        .buttonStyle(.borderless)
        .imageScale(.large)
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private func move(_ delta: Int) {
        guard !items.isEmpty else { return }
        selectedIndex = min(max(0, selectedIndex + delta), items.count - 1)
    }

    private func copySelected() {
        guard items.indices.contains(selectedIndex) else { return }
        copy(items[selectedIndex].account.id, index: selectedIndex)
    }

    private func copy(_ id: String, index: Int) {
        selectedIndex = index
        do { try model.copy(id) } catch { model.report(error) }
    }

    private func openMain() {
        WindowActivation.showMain { openWindow(id: WindowID.main) }
    }
}
