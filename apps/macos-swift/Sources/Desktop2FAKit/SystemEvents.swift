import AppKit

/// Locks the vault on system sleep, display sleep, screen lock and fast user
/// switching (the model checks the vault's `lockOnSleep` setting), and feeds
/// in-app user activity to the idle auto-lock.
@MainActor
public final class SystemEventMonitor {
    private var observers: [(NotificationCenter, NSObjectProtocol)] = []
    private var eventMonitor: Any?
    private weak var model: VaultModel?

    public init(model: VaultModel) {
        self.model = model
    }

    public func start() {
        guard observers.isEmpty else { return }
        let ws = NSWorkspace.shared.notificationCenter
        let names: [Notification.Name] = [
            NSWorkspace.willSleepNotification,
            NSWorkspace.screensDidSleepNotification,
            NSWorkspace.sessionDidResignActiveNotification,  // fast user switching
        ]
        for n in names {
            let o = ws.addObserver(forName: n, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.model?.systemWillSleepOrLock() }
            }
            observers.append((ws, o))
        }
        let dnc = DistributedNotificationCenter.default()
        let lockObs = dnc.addObserver(forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main) {
            [weak self] _ in
            MainActor.assumeIsolated { self?.model?.systemWillSleepOrLock() }
        }
        observers.append((dnc, lockObs))

        eventMonitor = NSEvent.addLocalMonitorForEvents(
            matching: [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel]
        ) { [weak self] event in
            MainActor.assumeIsolated { self?.model?.noteActivity() }
            return event
        }
    }

    public func stop() {
        for (center, o) in observers { center.removeObserver(o) }
        observers.removeAll()
        if let m = eventMonitor { NSEvent.removeMonitor(m) }
        eventMonitor = nil
    }
}
