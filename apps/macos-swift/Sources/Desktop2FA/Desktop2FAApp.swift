import AppKit
import Desktop2FAKit
import SwiftUI
import VaultFFI

@main
struct Desktop2FAApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        Window("Desktop 2FA", id: WindowID.main) {
            MainWindow()
                .environment(appDelegate.model)
                .environment(appDelegate.router)
        }
        .defaultSize(width: 760, height: 540)
        .restorationBehavior(.disabled)
        .commands { AppCommands(model: appDelegate.model, router: appDelegate.router) }

        MenuBarExtra {
            MenuBarPanel()
                .environment(appDelegate.model)
                .environment(appDelegate.router)
        } label: {
            MenuBarLabel(model: appDelegate.model, router: appDelegate.router)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView()
                .environment(appDelegate.model)
                .environment(appDelegate.router)
                .environment(appDelegate.preferences)
        }
        .restorationBehavior(.disabled)
    }
}

enum WindowID {
    static let main = "main"
}

struct MenuBarLabel: View {
    let model: VaultModel
    let router: UIRouter
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Image(systemName: model.status == .unlocked ? "lock.open" : "lock.shield")
            .accessibilityLabel(model.status == .unlocked ? "Desktop 2FA, unlocked" : "Desktop 2FA, locked")
            .onAppear { router.openMainWindow = { [openWindow] in openWindow(id: WindowID.main) } }
    }
}

/// The app is menu bar only (accessory activation policy: no Dock icon, no ⌘-Tab
/// entry). Opening a window does not activate such an app by itself, so every
/// "show this window" path goes through here to bring it forward with focus.
@MainActor
enum WindowActivation {
    static func mainWindow() -> NSWindow? {
        NSApp.windows.first { QuitOnCloseController.isMainWindow(identifier: $0.identifier?.rawValue) }
    }

    static func settingsWindow() -> NSWindow? {
        NSApp.windows.first { $0.identifier?.rawValue.contains("Settings") == true }
    }

    /// Activate the app and make the window `find` returns key and frontmost
    /// (retrying briefly: SwiftUI creates a newly opened window on a later turn).
    static func bringForward(_ find: @escaping @MainActor () -> NSWindow?, attempt: Int = 0) {
        activate()
        if let w = find(), w.isVisible || w.isMiniaturized {
            if w.isMiniaturized { w.deminiaturize(nil) }
            w.makeKeyAndOrderFront(nil)
            w.orderFrontRegardless()
            return
        }
        guard attempt < 20 else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
            MainActor.assumeIsolated { bringForward(find, attempt: attempt + 1) }
        }
    }

    /// Open (or re-show) the main window in front. `open` is SwiftUI's openWindow
    /// when the caller has one; otherwise the Window menu's item is used.
    static func showMain(using open: (() -> Void)? = nil) {
        if let w = mainWindow(), w.isVisible || w.isMiniaturized {
            bringForward(mainWindow)
            return
        }
        if let open { open() } else { performMainMenuItem(key: "0", modifiers: .command) }
        bringForward(mainWindow)
    }

    static func showSettings(using open: () -> Void) {
        open()
        bringForward(settingsWindow)
    }

    private static func performMainMenuItem(key: String, modifiers: NSEvent.ModifierFlags) {
        for top in NSApp.mainMenu?.items ?? [] {
            guard let menu = top.submenu else { continue }
            menu.update()
            if let i = menu.items.firstIndex(where: { $0.keyEquivalent == key && $0.keyEquivalentModifierMask == modifiers }) {
                menu.performActionForItem(at: i)
                return
            }
        }
    }

    /// App-modal open/save panels: make sure they come up in front of other apps.
    static func runModal(_ panel: NSSavePanel) -> NSApplication.ModalResponse {
        activate()
        return panel.runModal()
    }

    /// Only called for user-initiated "show" paths (launch, reopen, menu bar
    /// panel buttons, menu commands). The cooperative `NSApp.activate()` is
    /// refused when another app is active and has not yielded, which is the
    /// normal case for an accessory app launched with `open` or reopened (no
    /// Dock click activates it), leaving the window unfocused behind others;
    /// the older call activates it. Reached through a protocol so the SDK's
    /// deprecation of it does not warn.
    static func activate() {
        (NSApp as LegacyActivation).activate(ignoringOtherApps: true)
    }
}

@MainActor private protocol LegacyActivation {
    func activate(ignoringOtherApps flag: Bool)
}
extension NSApplication: LegacyActivation {}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model: VaultModel
    let router = UIRouter()
    let preferences: AppPreferences
    let closeController: QuitOnCloseController
    private var monitor: SystemEventMonitor?
    private var activeObserver: NSObjectProtocol?
    private var closeObserver: NSObjectProtocol?

    override init() {
        // No window/state restoration: nothing about the vault survives a relaunch except the vault file.
        UserDefaults.standard.register(defaults: ["NSQuitAlwaysKeepsWindows": false])
        #if DEBUG
        let auth = DebugSnapshot.scriptedAuthenticator()
        model = VaultModel.makeDefault(authenticator: auth, clock: DebugSnapshot.pinnedClock())
        #else
        model = VaultModel.makeDefault()
        #endif
        // Test / development overrides keep app preferences out of the real domain.
        preferences = AppPreferences(store: AppPreferences.store(for: model.config))
        closeController = QuitOnCloseController(preferences: preferences)
        super.init()
    }

    func applicationWillFinishLaunching(_ notification: Notification) {
        // Menu bar only: no Dock icon, no ⌘-Tab entry, at all times. The bundle's
        // Info.plist sets LSUIElement; this covers binaries run outside a bundle
        // (debug builds), so both behave the same.
        NSApp.setActivationPolicy(.accessory)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        model.startTicking()
        let m = SystemEventMonitor(model: model)
        m.start()
        monitor = m
        // No-prompt mode: unlock at launch and whenever the app is brought forward.
        model.requestAutoUnlock()
        activeObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.model.requestAutoUnlock() }
        }
        // "Quit when the window is closed": only the user closing the main window.
        closeObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification, object: nil, queue: .main
        ) { [weak self] note in
            let window = note.object.map { UncheckedWindow($0) }
            MainActor.assumeIsolated {
                guard let self, let w = window?.object as? NSWindow else { return }
                let isSheet = w.isSheet || w.sheetParent != nil
                let quit = self.closeController.shouldQuit(closingWindowIdentifier: w.identifier?.rawValue, isSheet: isSheet)
                #if DEBUG
                fputs("debug: willClose id=\(w.identifier?.rawValue ?? "nil") sheet=\(isSheet) quit=\(quit)\n", stderr)
                #endif
                if quit {
                    DispatchQueue.main.async { NSApp.terminate(nil) }
                }
            }
        }
        // Reopen ("open" / Finder / Spotlight on the running app): handled here
        // directly; with SwiftUI's own app delegate in between,
        // applicationShouldHandleReopen did not reach the adaptor (verified).
        NSAppleEventManager.shared().setEventHandler(
            self, andSelector: #selector(handleReopen(_:withReplyEvent:)),
            forEventClass: AEEventClass(kCoreEventClass), andEventID: AEEventID(kAEReopenApplication))
        // An accessory app is not activated at launch when started outside
        // LaunchServices; show the main window in front as before.
        DispatchQueue.main.async { [router] in WindowActivation.showMain(using: router.openMainWindow) }
        #if DEBUG
        DebugSnapshot.start(model: model, router: router, closeController: closeController)
        #endif
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false  // keep running in the menu bar (the quit-on-close preference is handled above)
    }

    /// No Dock icon to click: launching the app again (Finder, Spotlight, `open`)
    /// brings the main window forward.
    @objc private func handleReopen(_ event: NSAppleEventDescriptor, withReplyEvent reply: NSAppleEventDescriptor) {
        #if DEBUG
        fputs("debug: reopen event\n", stderr)
        #endif
        WindowActivation.showMain(using: router.openMainWindow)
    }


    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        closeController.noteTerminating()
        return .terminateNow
    }

    func applicationWillTerminate(_ notification: Notification) {
        #if DEBUG
        fputs("debug: applicationWillTerminate\n", stderr)
        #endif
        monitor?.stop()
        model.lock()
    }
}

/// Carries a notification's object (posted on the main thread) into MainActor.assumeIsolated.
private struct UncheckedWindow: @unchecked Sendable {
    let object: Any
    init(_ object: Any) { self.object = object }
}

/// Cross-view UI requests (menu commands -> main window).
@MainActor
@Observable
final class UIRouter {
    enum Sheet: Identifiable {
        case add(AddAccountSheet.Mode)
        case importFile
        case edit(AccountSummary)
        case export(AccountSummary)

        var id: String {
            switch self {
            case .add(let m): "add-\(m)"
            case .importFile: "import"
            case .edit(let a): "edit-\(a.id)"
            case .export(let a): "export-\(a.id)"
            }
        }
    }

    var sheet: Sheet?
    /// SwiftUI's openWindow for the main window, captured from a view that has it
    /// (the app delegate has none); used for reopen and launch.
    @ObservationIgnored var openMainWindow: (() -> Void)?
    /// Incremented to ask the main window to focus its search field.
    var searchFocusRequest = 0
    /// Brief confirmation shown at the bottom of the main window.
    var toast: String?
    private var toastTask: Task<Void, Never>?

    func show(toast text: String) {
        toast = text
        toastTask?.cancel()
        toastTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.5))
            if !Task.isCancelled { self?.toast = nil }
        }
    }
}

struct AppCommands: Commands {
    let model: VaultModel
    let router: UIRouter
    @Environment(\.openWindow) private var openWindow

    private func showMain() {
        WindowActivation.showMain { openWindow(id: WindowID.main) }
    }

    /// The app is menu bar only, so its main menu is never displayed; it exists for
    /// the key equivalents. SwiftUI does not refresh a hidden menu's enabled state
    /// (items disabled at launch stayed disabled after unlocking and swallowed
    /// ⌘N/⌘K/⌘L), so the items stay enabled and check the state when invoked.
    private func whenReady(_ action: () -> Void) {
        guard model.isReady else { NSSound.beep(); return }
        action()
    }

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("Add Account…") { whenReady { showMain(); router.sheet = .add(.manual) } }
                .keyboardShortcut("n")
            Button("Import from File…") { whenReady { showMain(); router.sheet = .importFile } }
                .keyboardShortcut("i", modifiers: [.command, .shift])
        }
        CommandMenu("Vault") {
            Button("Find Account") { whenReady { showMain(); router.searchFocusRequest += 1 } }
                .keyboardShortcut("k")
            Divider()
            Button("Lock") { if model.status == .unlocked { model.lock() } else { NSSound.beep() } }
                .keyboardShortcut("l")
        }
        CommandGroup(after: .windowArrangement) {
            Button("Desktop 2FA Window") { showMain() }
                .keyboardShortcut("0")
        }
    }
}

extension VaultModel {
    /// Run `op` on the main actor; errors (except cancellation) go to the app alert.
    func perform(_ op: @escaping @MainActor () async throws -> Void) {
        Task { @MainActor in
            do { try await op() } catch { self.report(error) }
        }
    }
}
