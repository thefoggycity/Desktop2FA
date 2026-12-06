import Foundation
import Observation

/// Where app preferences (not vault settings, nothing secret) are stored.
public protocol PreferenceStore: AnyObject {
    func bool(forKey key: String) -> Bool?
    func set(_ value: Bool, forKey key: String)
}

/// The app's own preferences domain (`UserDefaults.standard` in the real app).
public final class UserDefaultsPreferenceStore: PreferenceStore {
    public let defaults: UserDefaults
    public init(_ defaults: UserDefaults = .standard) { self.defaults = defaults }
    public func bool(forKey key: String) -> Bool? { defaults.object(forKey: key) as? Bool }
    public func set(_ value: Bool, forKey key: String) { defaults.set(value, forKey: key) }
}

/// A property list file next to a test / development vault, so overridden runs
/// never write the real app's preferences domain.
public final class FilePreferenceStore: PreferenceStore {
    public static let fileName = "preferences.plist"
    public let url: URL
    public init(url: URL) { self.url = url }

    private func load() -> [String: Any] {
        guard let data = try? Data(contentsOf: url),
              let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else { return [:] }
        return dict
    }

    public func bool(forKey key: String) -> Bool? { load()[key] as? Bool }

    public func set(_ value: Bool, forKey key: String) {
        var dict = load()
        dict[key] = value
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        if let data = try? PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0) {
            try? data.write(to: url, options: .atomic)
        }
    }
}

/// Kept only in memory (overrides that still point at the real vault directory).
public final class MemoryPreferenceStore: PreferenceStore {
    private var values: [String: Bool] = [:]
    public init() {}
    public func bool(forKey key: String) -> Bool? { values[key] }
    public func set(_ value: Bool, forKey key: String) { values[key] = value }
}

/// App behaviour preferences (UI only; not part of the encrypted vault).
@MainActor
@Observable
public final class AppPreferences {
    public static let quitOnMainWindowCloseKey = "QuitWhenMainWindowCloses"

    @ObservationIgnored public let store: PreferenceStore

    /// Closing the main window quits the app instead of leaving it in the menu bar. Default off.
    public var quitOnMainWindowClose: Bool {
        didSet { store.set(quitOnMainWindowClose, forKey: Self.quitOnMainWindowCloseKey) }
    }

    public init(store: PreferenceStore) {
        self.store = store
        quitOnMainWindowClose = store.bool(forKey: Self.quitOnMainWindowCloseKey) ?? false
    }

    /// The store for `config`, following AppConfig's overrides:
    ///   * no override: the app's preferences domain (UserDefaults.standard)
    ///   * explicit vault directory: a plist in that directory
    ///   * other overrides (keychain service only): memory only
    public static func store(for config: AppConfig) -> PreferenceStore {
        guard config.isOverridden else { return UserDefaultsPreferenceStore(.standard) }
        let real = AppConfig.defaultVaultDirectory().standardizedFileURL.resolvingSymlinksInPath().path
        let dir = config.vaultDirectory.standardizedFileURL.resolvingSymlinksInPath()
        guard dir.path != real else { return MemoryPreferenceStore() }
        return FilePreferenceStore(url: dir.appendingPathComponent(FilePreferenceStore.fileName, isDirectory: false))
    }
}

/// Decides whether closing a window should quit the app ("Quit when the window
/// is closed"). Only the user closing the main window counts: Settings, sheets,
/// the menu bar panel, closes the app does itself (e.g. on lock) and closes
/// during termination never quit.
@MainActor
public final class QuitOnCloseController {
    /// SwiftUI gives the `Window(id: "main")` scene's NSWindow this identifier
    /// (or one starting with it followed by "-").
    public static let mainWindowIdentifier = "main"

    public let preferences: AppPreferences
    private var programmaticDepth = 0
    public private(set) var isTerminating = false

    public init(preferences: AppPreferences) { self.preferences = preferences }

    public static func isMainWindow(identifier: String?) -> Bool {
        guard let id = identifier else { return false }
        return id == mainWindowIdentifier || id.hasPrefix(mainWindowIdentifier + "-")
    }

    /// Run `body`, in which the app closes windows itself; those closes never quit.
    public func closingProgrammatically(_ body: () -> Void) {
        programmaticDepth += 1
        defer { programmaticDepth -= 1 }
        body()
    }

    public func noteTerminating() { isTerminating = true }

    /// Called when a window is about to close. True: the app should terminate.
    public func shouldQuit(closingWindowIdentifier identifier: String?, isSheet: Bool) -> Bool {
        guard preferences.quitOnMainWindowClose, !isSheet, programmaticDepth == 0, !isTerminating else { return false }
        return Self.isMainWindow(identifier: identifier)
    }
}
