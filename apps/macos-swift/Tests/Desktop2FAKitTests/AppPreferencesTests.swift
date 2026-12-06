import Foundation
import Testing
@testable import Desktop2FAKit

@MainActor
@Suite("Quit-on-close preference")
struct AppPreferencesTests {
    @Test func defaultsToOffAndPersists() {
        let dir = TempDir(); defer { dir.cleanup() }
        let url = dir.url.appendingPathComponent(FilePreferenceStore.fileName)
        let p = AppPreferences(store: FilePreferenceStore(url: url))
        #expect(p.quitOnMainWindowClose == false)
        #expect(!FileManager.default.fileExists(atPath: url.path))  // nothing written until changed

        p.quitOnMainWindowClose = true
        #expect(AppPreferences(store: FilePreferenceStore(url: url)).quitOnMainWindowClose == true)
        p.quitOnMainWindowClose = false
        #expect(AppPreferences(store: FilePreferenceStore(url: url)).quitOnMainWindowClose == false)
    }

    @Test func overridesNeverUseTheRealPreferencesDomain() {
        let dir = TempDir(); defer { dir.cleanup() }
        // Explicit test vault dir: a plist next to the test vault.
        let s1 = AppPreferences.store(for: AppConfig(vaultDirectory: dir.url, keychainService: "local.desktop2fa.test.x"))
        #expect((s1 as? FilePreferenceStore)?.url.deletingLastPathComponent().resolvingSymlinksInPath().path
                == dir.url.resolvingSymlinksInPath().path)
        // Keychain-service-only override (vault dir is the real one): memory only.
        let s2 = AppPreferences.store(for: AppConfig(vaultDirectory: AppConfig.defaultVaultDirectory(),
                                                     keychainService: "local.desktop2fa.test.x"))
        #expect(s2 is MemoryPreferenceStore)
        // No override: the app's own domain (inspected, not written).
        let s3 = AppPreferences.store(for: AppConfig(vaultDirectory: AppConfig.defaultVaultDirectory(),
                                                     keychainService: AppConfig.defaultKeychainService, isOverridden: false))
        #expect((s3 as? UserDefaultsPreferenceStore)?.defaults == UserDefaults.standard)
    }

    @Test func onlyTheMainWindowQuits() {
        let p = AppPreferences(store: MemoryPreferenceStore())
        let c = QuitOnCloseController(preferences: p)
        // Off (default): nothing quits.
        #expect(!c.shouldQuit(closingWindowIdentifier: "main", isSheet: false))

        p.quitOnMainWindowClose = true
        #expect(c.shouldQuit(closingWindowIdentifier: "main", isSheet: false))
        #expect(c.shouldQuit(closingWindowIdentifier: "main-AppWindow-1", isSheet: false))
        #expect(!c.shouldQuit(closingWindowIdentifier: "com_apple_SwiftUI_Settings_window", isSheet: false))
        #expect(!c.shouldQuit(closingWindowIdentifier: nil, isSheet: false))         // menu bar panel, alerts
        #expect(!c.shouldQuit(closingWindowIdentifier: "mainly", isSheet: false))
        #expect(!c.shouldQuit(closingWindowIdentifier: "main", isSheet: true))       // a sheet on the main window
    }

    @Test func programmaticClosesAndTerminationNeverQuit() {
        let p = AppPreferences(store: MemoryPreferenceStore())
        p.quitOnMainWindowClose = true
        let c = QuitOnCloseController(preferences: p)
        var inside = true
        c.closingProgrammatically {
            // e.g. windows the app closes itself when it locks
            inside = c.shouldQuit(closingWindowIdentifier: "main", isSheet: false)
        }
        #expect(inside == false)
        #expect(c.shouldQuit(closingWindowIdentifier: "main", isSheet: false))  // scope ended
        c.noteTerminating()
        #expect(!c.shouldQuit(closingWindowIdentifier: "main", isSheet: false))
    }
}
