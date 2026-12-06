import Foundation
import Testing
import VaultFFI
@testable import Desktop2FAKit

@MainActor
@Suite("VaultModel against a real VaultEngine")
struct VaultModelTests {
    @Test func systemAuthModeSetupLockUnlockAndRepair() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let m = makeModel(dir, security: sec)
        #expect(m.status == .uninitialized)
        #expect(m.unlockMode == nil)

        // The vault passphrase is mandatory and has a minimum length (engine-enforced).
        await #expect(throws: AppError.self) {
            try await m.setup(vaultPassphrase: "", choice: UnlockChoice(useKeychain: true, gate: .system))
        }
        await #expect(throws: VaultError.self) {
            try await m.setup(vaultPassphrase: "short", choice: UnlockChoice(useKeychain: true, gate: .system))
        }
        #expect(m.status == .uninitialized)
        #expect(sec.keyCount == 0)

        try await m.setupSystem()
        #expect(m.status == .unlocked)
        #expect(m.unlockMode == .keystore)
        #expect(m.unlockChoice == UnlockChoice(useKeychain: true, gate: .system))
        #expect(m.hasVaultPassphrase && m.isReady && !m.needsVaultPassphrase)
        #expect(sec.keyCount == 1)
        #expect(sec.requireBiometric(m.engine.vaultId()!) == false)
        let perms = try FileManager.default.attributesOfItem(atPath: dir.url.path)[.posixPermissions] as? Int
        #expect(perms == 0o700)

        try m.addManual(manual("GitHub", "alice", "JBSWY3DPEHPK3PXP"))
        #expect(m.codes.count == 1)

        m.lock()
        #expect(m.status == .locked)
        #expect(m.codes.isEmpty)
        #expect(m.settings == nil)

        try await m.unlockWithSystem()
        #expect(m.status == .unlocked)
        #expect(m.codes.count == 1)
        #expect(sec.authRequests == [true])

        // "Use vault passphrase instead" works without touching the keychain.
        m.lock()
        try await m.unlockWithPassphrase(PW)
        #expect(m.status == .unlocked)
        #expect(sec.loadCount == 1)

        // Missing keychain key -> NotFound, flagged; vault passphrase with rebind restores it.
        m.lock()
        let vid = m.engine.vaultId()!
        try sec.deleteMasterKey(vaultId: vid)
        await #expect(throws: VaultError.Security(source: .NotFound)) { try await m.unlockWithSystem() }
        #expect(m.keychainKeyMissing)
        #expect(m.status == .locked)
        await #expect(throws: VaultError.WrongPassphrase) {
            try await m.unlockWithPassphrase("wrong passphrase", rebindKeychain: true)
        }
        try await m.unlockWithPassphrase(PW, rebindKeychain: true)
        #expect(m.status == .unlocked)
        #expect(!m.keychainKeyMissing)
        #expect(sec.keyCount == 1)

        // Cancelled Touch ID is a silent cancellation.
        m.lock()
        sec.nextLoadError = .Cancelled
        do {
            try await m.unlockWithSystem()
            Issue.record("expected cancellation")
        } catch {
            #expect(ErrorText.isCancellation(error))
            #expect(ErrorText.message(for: error) == nil)
        }
        #expect(m.status == .locked)
    }

    @Test func passphraseOnlySetupAndUnlock() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let m = makeModel(dir, security: sec)
        await #expect(throws: AppError.self) { try await m.setupPassphraseOnly("") }
        try await m.setupPassphraseOnly("pass phrase 1")
        #expect(m.status == .unlocked)
        #expect(m.unlockMode == .passphraseOnly)
        #expect(m.unlockChoice?.useKeychain == false)
        #expect(sec.keyCount == 0, "passphrase-only must not touch the keychain")
        try m.addManual(manual("Mail", "bob", "GEZDGNBVGY3TQOJQ"))

        m.lock()
        #expect(m.codes.isEmpty)
        await #expect(throws: VaultError.PassphraseRequired) { try await m.unlockWithSystem() }
        #expect(sec.loadCount == 0)
        await #expect(throws: VaultError.WrongPassphrase) { try await m.unlockWithPassphrase("nope nope") }
        try await m.unlockWithPassphrase("pass phrase 1")
        #expect(m.status == .unlocked)
        #expect(m.codes.count == 1)

        // A fresh model (app relaunch) sees the mode while locked.
        let m2 = makeModel(dir, security: sec)
        #expect(m2.status == .locked)
        #expect(m2.unlockMode == .passphraseOnly)
        #expect(m2.codes.isEmpty)
    }

    @Test func appPasswordModeUnlockThrottleAndChange() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let clock = TestClock(1_000_000)
        let m = makeModel(dir, security: sec, clock: clock)
        await #expect(throws: AppError.self) {
            try await m.setup(vaultPassphrase: PW, choice: UnlockChoice(useKeychain: true, gate: .appPassword), appPassword: "")
        }
        await #expect(throws: VaultError.self) { try await m.setupAppPassword("123") }  // < 4 characters
        try await m.setupAppPassword("1234")
        #expect(m.unlockMode == .keystoreAppPassword)
        #expect(m.unlockChoice == UnlockChoice(useKeychain: true, gate: .appPassword))
        #expect(sec.keyCount == 1)
        try m.addManual(manual("A", "a", "JBSWY3DPEHPK3PXP"))

        // Relaunch: locked; the system unlock path refuses without touching the keychain.
        let m2 = makeModel(dir, security: sec, clock: clock)
        #expect(m2.status == .locked)
        await #expect(throws: VaultError.AppPasswordRequired) { try await m2.unlockWithSystem() }
        #expect(await m2.autoUnlockOnShow() == false)
        #expect(sec.loadCount == 0)

        // Two free wrong attempts, then a growing delay.
        for _ in 0..<2 {
            await #expect(throws: VaultError.WrongAppPassword) { try await m2.unlockWithAppPassword("0000") }
            #expect(m2.appPasswordWait() == 0)
        }
        await #expect(throws: VaultError.WrongAppPassword) { try await m2.unlockWithAppPassword("0000") }
        #expect(m2.appPasswordWait() == 2)
        #expect(m2.status == .locked && m2.codes.isEmpty)
        // While throttled even the right password is not tried (no keychain read).
        let loads = sec.loadCount
        await #expect(throws: AppError.self) { try await m2.unlockWithAppPassword("1234") }
        #expect(sec.loadCount == loads)
        clock.advance(2)
        await #expect(throws: VaultError.WrongAppPassword) { try await m2.unlockWithAppPassword("9999") }
        #expect(m2.appPasswordWait() == 4)
        clock.advance(4)
        try await m2.unlockWithAppPassword("1234")
        #expect(m2.status == .unlocked && m2.codes.count == 1)
        #expect(m2.appPasswordThrottle.failures == 0)
        #expect(sec.authRequests.allSatisfy { !$0 }, "never a system prompt in app-password mode")

        // Export asks for the app password (throttled the same way).
        let id = try #require(m2.codes.first?.account.id)
        await #expect(throws: VaultError.AppPasswordRequired) { _ = try await m2.exportURI(id, auth: .system) }
        await #expect(throws: VaultError.WrongAppPassword) { _ = try await m2.exportURI(id, auth: .appPassword("0000")) }
        #expect(try await m2.exportURI(id, auth: .appPassword("1234")).contains("JBSWY3DPEHPK3PXP"))
        #expect(try await m2.exportURI(id, auth: .passphrase(PW)).contains("JBSWY3DPEHPK3PXP"))

        // Changing the app password needs the vault passphrase.
        await #expect(throws: VaultError.WrongPassphrase) { try await m2.changeAppPassword(vaultPassphrase: "wrong one", new: "5678") }
        try await m2.changeAppPassword(vaultPassphrase: PW, new: "5678")
        m2.lock()
        await #expect(throws: VaultError.WrongAppPassword) { try await m2.unlockWithAppPassword("1234") }
        try await m2.unlockWithAppPassword("5678")
        // The vault passphrase still opens it.
        m2.lock()
        try await m2.unlockWithPassphrase(PW)
        #expect(m2.isReady)
    }

    @Test func attemptThrottleSchedule() {
        #expect((1...9).map { AttemptThrottle.delay(afterFailures: $0) } == [0, 0, 2, 4, 8, 16, 32, 60, 60])
        var t = AttemptThrottle()
        let now = Date(timeIntervalSince1970: 0)
        for _ in 0..<3 { t.recordFailure(now: now) }
        #expect(t.remaining(now: now) == 2)
        #expect(t.remaining(now: now.addingTimeInterval(1.5)) == 0.5)
        #expect(t.remaining(now: now.addingTimeInterval(3)) == 0)
        t.reset()
        #expect(t.failures == 0 && t.remaining(now: now) == 0)
    }

    @Test func settingsTransitionsFollowTheVaultPassphraseRule() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let m = makeModel(dir, security: sec)
        try await m.setupPassphraseOnly()
        let system = UnlockChoice(useKeychain: true, gate: .system)
        let none = UnlockChoice(useKeychain: true, gate: .none)
        let app = UnlockChoice(useKeychain: true, gate: .appPassword)
        let off = UnlockChoice(useKeychain: false, gate: .system)

        // Keychain on (weaker than passphrase-only): needs the vault passphrase.
        #expect(m.requirements(for: system) == UnlockChangeRequirements(vaultPassphrase: true, newAppPassword: false))
        await #expect(throws: VaultError.PassphraseRequired) {
            try await m.changeUnlock(to: system, vaultPassphrase: nil, newAppPassword: nil)
        }
        await #expect(throws: VaultError.WrongPassphrase) {
            try await m.changeUnlock(to: system, vaultPassphrase: "wrong one", newAppPassword: nil)
        }
        try await m.changeUnlock(to: system, vaultPassphrase: PW, newAppPassword: nil)
        #expect(m.unlockMode == .keystore && sec.keyCount == 1)

        // System auth -> don't ask: weaker, passphrase.
        #expect(m.requirements(for: none).vaultPassphrase)
        try await m.changeUnlock(to: none, vaultPassphrase: PW, newAppPassword: nil)
        #expect(m.unlockMode == .keystoreNoPrompt)
        // Don't ask -> system auth: stronger, nothing extra.
        #expect(!m.requirements(for: system).vaultPassphrase)
        try await m.changeUnlock(to: system, vaultPassphrase: nil, newAppPassword: nil)
        #expect(m.unlockMode == .keystore)
        // -> app password: passphrase and a new app password.
        #expect(m.requirements(for: app) == UnlockChangeRequirements(vaultPassphrase: true, newAppPassword: true))
        await #expect(throws: VaultError.AppPasswordRequired) {
            try await m.changeUnlock(to: app, vaultPassphrase: PW, newAppPassword: nil)
        }
        try await m.changeUnlock(to: app, vaultPassphrase: PW, newAppPassword: "4321")
        #expect(m.unlockMode == .keystoreAppPassword)
        // Keychain off: stronger, nothing extra; the key is deleted.
        #expect(!m.requirements(for: off).vaultPassphrase)
        try await m.changeUnlock(to: off, vaultPassphrase: nil, newAppPassword: nil)
        #expect(m.unlockMode == .passphraseOnly && sec.keyCount == 0)

        // Change the vault passphrase: needs the current one; the old one stops working.
        await #expect(throws: VaultError.WrongPassphrase) { try await m.changeVaultPassphrase(current: "wrong one", new: "new passphrase") }
        await #expect(throws: VaultError.self) { try await m.changeVaultPassphrase(current: PW, new: "short") }
        try await m.changeVaultPassphrase(current: PW, new: "new passphrase")
        m.lock()
        await #expect(throws: VaultError.WrongPassphrase) { try await m.unlockWithPassphrase(PW) }
        try await m.unlockWithPassphrase("new passphrase")
    }

    @Test func noPromptAutoUnlocksOnShowWithoutLoops() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let clock = TestClock(Date().timeIntervalSince1970)
        let m = makeModel(dir, security: sec, clock: clock)
        try await m.setupNoPrompt()
        #expect(m.status == .unlocked)
        #expect(m.unlockMode == .keystoreNoPrompt)
        #expect(sec.requireBiometric(m.engine.vaultId()!) == false)
        try m.addManual(manual("A", "a", "JBSWY3DPEHPK3PXP"))
        var s = try #require(m.settings)
        s.autoLockSecs = 60
        try m.updateSettings(s)

        // Showing while unlocked does nothing.
        #expect(await m.autoUnlockOnShow() == false)
        #expect(sec.loadCount == 0)

        // App relaunch: a fresh model is locked until shown, then unlocks without a prompt.
        let m2 = makeModel(dir, security: sec, clock: clock)
        #expect(m2.status == .locked)
        #expect(m2.unlockMode == .keystoreNoPrompt)
        #expect(await m2.autoUnlockOnShow())
        #expect(m2.status == .unlocked)
        #expect(m2.codes.count == 1)
        #expect(sec.authRequests == [false])

        // Idle auto-lock still drops everything, and ticking does not unlock again (no loop).
        m2.noteActivity()
        clock.advance(61)
        m2.tick()
        #expect(m2.status == .locked)
        #expect(m2.codes.isEmpty)
        for _ in 0..<3 { clock.advance(1); m2.tick() }
        #expect(m2.status == .locked)
        #expect(sec.loadCount == 1)

        // Next show: silent unlock. Concurrent show events load the key once.
        async let a = m2.autoUnlockOnShow()
        async let b = m2.autoUnlockOnShow()
        let results = await [a, b]
        #expect(results.filter { $0 }.count == 1)
        #expect(m2.status == .unlocked)
        #expect(sec.loadCount == 2)
        #expect(sec.authRequests == [false, false])

        // Sleep lock, then show again.
        m2.systemWillSleepOrLock()
        #expect(m2.status == .locked)
        #expect(await m2.autoUnlockOnShow())

        // Export: no re-authentication call at all in this mode.
        let id = try #require(m2.codes.first?.account.id)
        let uri = try await m2.exportURI(id, auth: .system)
        #expect(uri.contains("JBSWY3DPEHPK3PXP"))
        #expect(sec.loadCount == 3)
    }

    @Test func noPromptMissingKeychainItemLandsOnLockedScreenOnce() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let m = makeModel(dir, security: sec)
        try await m.setupNoPrompt()
        m.lock()
        try sec.deleteMasterKey(vaultId: m.engine.vaultId()!)

        #expect(await m.autoUnlockOnShow() == false)
        #expect(m.status == .locked)
        #expect(m.keychainKeyMissing)
        #expect(m.autoUnlockError != nil)
        #expect(!m.autoUnlocking)
        #expect(m.hasVaultPassphrase, "vault passphrase path offered on the lock screen")
        // Further show events do not retry on their own.
        for _ in 0..<3 { #expect(await m.autoUnlockOnShow() == false) }
        #expect(sec.loadCount == 1)

        // A manual click retries once (still missing).
        await #expect(throws: VaultError.Security(source: .NotFound)) { try await m.unlockWithSystem() }
        #expect(sec.loadCount == 2)
        #expect(await m.autoUnlockOnShow() == false)
        #expect(sec.loadCount == 2)

        // A denied keychain dialog (cancellation) is not retried either.
        try await m.unlockWithPassphrase(PW, rebindKeychain: true)
        #expect(m.status == .unlocked)
        #expect(!m.keychainKeyMissing && m.autoUnlockError == nil)
        #expect(sec.requireBiometric(m.engine.vaultId()!) == false)
        m.lock()
        sec.nextLoadError = .Cancelled
        #expect(await m.autoUnlockOnShow() == false)
        #expect(m.autoUnlockError != nil)
        #expect(await m.autoUnlockOnShow() == false)
        #expect(sec.loadCount == 3)
        // Manual unlock works and re-arms the automatic one.
        try await m.unlockWithSystem()
        #expect(m.status == .unlocked && m.autoUnlockError == nil)
        m.lock()
        #expect(await m.autoUnlockOnShow())
    }

    @Test func appPasswordMissingKeychainItemFallsBackToVaultPassphrase() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let m = makeModel(dir, security: sec)
        try await m.setupAppPassword("1234")
        m.lock()
        try sec.deleteMasterKey(vaultId: m.engine.vaultId()!)
        await #expect(throws: VaultError.Security(source: .NotFound)) { try await m.unlockWithAppPassword("1234") }
        #expect(m.keychainKeyMissing && m.status == .locked)
        #expect(m.appPasswordThrottle.failures == 0, "a missing item is not a wrong password")
        try await m.unlockWithPassphrase(PW, rebindKeychain: true)
        #expect(sec.keyCount == 1 && !m.keychainKeyMissing)
        m.lock()
        try await m.unlockWithAppPassword("1234")
        #expect(m.isReady)
    }

    @Test func autoUnlockDoesNothingInPromptingModes() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let m = makeModel(dir, security: sec)
        try await m.setupSystem()
        m.lock()
        #expect(await m.autoUnlockOnShow() == false)
        #expect(sec.loadCount == 0)
        #expect(m.status == .locked)
        try await m.unlockWithSystem()
        #expect(sec.authRequests == [true])
    }

    @Test func slotLessNoPromptFixtureForcesAVaultPassphrase() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        try installFixture("v1b-no-prompt.d2fa", into: dir, security: sec)
        let m = makeModel(dir, security: sec)
        #expect(m.status == .locked && m.unlockMode == .keystoreNoPrompt)
        #expect(!m.hasVaultPassphrase)
        #expect(await m.autoUnlockOnShow())
        #expect(m.status == .unlocked)
        // Unlocked but incomplete: codes withheld, copying refused, settings changes refused.
        #expect(m.needsVaultPassphrase && !m.isReady)
        #expect(m.codes.isEmpty)
        #expect(throws: AppError.self) { try m.copy("anything") }
        await #expect(throws: VaultError.VaultPassphraseNotSet) {
            try await m.changeUnlock(to: UnlockChoice(useKeychain: true, gate: .system), vaultPassphrase: nil, newAppPassword: nil)
        }
        await #expect(throws: VaultError.self) { try await m.setVaultPassphrase("short") }
        #expect(m.needsVaultPassphrase)
        // The sheet's other way out: Lock.
        m.lock()
        #expect(m.status == .locked && !m.needsVaultPassphrase)
        #expect(await m.autoUnlockOnShow())
        #expect(m.needsVaultPassphrase)

        try await m.setVaultPassphrase(PW)
        #expect(m.isReady && m.hasVaultPassphrase)
        #expect(m.codes.map(\.account.issuer).sorted() == ["ACME", "Bank", "Counter"])
        // Can't be set twice (only changed with the current one).
        await #expect(throws: VaultError.self) { try await m.setVaultPassphrase("another passphrase") }
        m.lock()
        try await m.unlockWithPassphrase(PW)
        #expect(m.isReady)
    }

    @Test func slotLessSystemAuthFixtureAsksTheSystemAgainToSetThePassphrase() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        try installFixture("v1b-keystore-accounts.d2fa", into: dir, security: sec)
        let m = makeModel(dir, security: sec)
        #expect(m.unlockMode == .keystore && !m.hasVaultPassphrase)
        try await m.unlockWithSystem()
        #expect(m.needsVaultPassphrase && m.codes.isEmpty)
        #expect(sec.authRequests == [true])
        sec.nextLoadError = .Cancelled
        await #expect(throws: VaultError.Security(source: .Cancelled)) { try await m.setVaultPassphrase(PW) }
        #expect(m.needsVaultPassphrase)
        try await m.setVaultPassphrase(PW)
        #expect(sec.authRequests == [true, true, true])
        #expect(m.isReady && m.codes.count == 3)
    }

    @Test func noSystemAuthPreselectsAppPasswordAndRefusesSystemMode() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        sec.systemAuth = .none
        let m = makeModel(dir, security: sec)
        #expect(!m.systemAuthAvailable)
        #expect(UnlockChoice.defaultChoice(systemAuth: m.biometricKind) == UnlockChoice(useKeychain: true, gate: .appPassword))
        #expect(UnlockChoice.defaultChoice(systemAuth: .touchId) == UnlockChoice(useKeychain: true, gate: .system))
        await #expect(throws: AppError.self) { try await m.setupSystem() }
        #expect(m.status == .uninitialized)
        try await m.setupAppPassword()
        await #expect(throws: AppError.self) {
            try await m.changeUnlock(to: UnlockChoice(useKeychain: true, gate: .system), vaultPassphrase: PW, newAppPassword: nil)
        }
    }

    @Test func keystoreWarningOnlyForUserSessionIsolation() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        for (iso, warn) in [(KeystoreIsolation.perApp, false), (.authGated, false), (.userSession, true)] {
            let sec = MemorySecurity()
            sec.isolation = iso
            let m = makeModel(dir, security: sec)
            #expect(m.keystoreIsolation == iso)
            #expect(m.showsKeystoreWarning == warn)
        }
    }

    @Test func unlockChoiceMapping() {
        for mode in [UnlockMode.passphraseOnly, .keystore, .keystoreNoPrompt, .keystoreAppPassword] {
            #expect(UnlockChoice(mode: mode).mode == mode)
        }
        // While the keychain is off the gate is remembered but irrelevant.
        for gate in OpenGate.allCases {
            #expect(UnlockChoice(useKeychain: false, gate: gate).mode == .passphraseOnly)
        }
        #expect(PlatformText.systemAuthName(.touchId) == "Touch ID or login password")
        #expect(PlatformText.systemAuthName(.systemPassword) == "Login password")
        #expect(PlatformText.gateCaption(.system, .none).contains("Not available"))
        #expect(PlatformText.helpParagraphs.map(\.0) == ["Vault passphrase", "System keychain (optional)",
                                                         "When opening the app (with keychain only)"])
        #expect(PlatformText.helpParagraphs[2].1.contains("not extra encryption"))
    }

    @Test func selectiveImportOf2fasFile() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let m = makeModel(dir)
        try await m.setupSystem()
        // Pre-existing account with the same secret as the file's "GitHub" entry -> duplicate.
        try m.addManual(manual("GitHub", "alice", "JBSWY3DPEHPK3PXP"))

        let outcome = try await m.stageImport(content: Fixtures.plain2fas, fileName: "backup.2fas", password: nil)
        #expect(outcome == .staged)
        let s = try #require(m.importSession)
        #expect(s.candidates.count == 3)
        let dup = s.candidates.filter(\.duplicate)
        #expect(dup.map(\.issuer) == ["GitHub"])
        // Duplicates are unselected, everything else selected by default.
        #expect(s.selected == Set(s.candidates.filter { !$0.duplicate }.map(\.index)))
        #expect(s.selectableCount == 2)
        let hotp = try #require(s.candidates.first { $0.issuer == "Counter" })
        #expect(hotp.otpType == .hotp)
        let mail = try #require(s.candidates.first { $0.issuer == "Mail" })
        #expect(mail.digits == 8 && mail.algorithm == .sha256)

        // Choose only "Mail".
        m.setImportSelection(hotp.index, false)
        #expect(m.importSession?.selected == [mail.index])
        let added = try m.commitImport()
        #expect(added == 1)
        #expect(m.importSession == nil)
        #expect(Set(m.codes.map(\.account.issuer)) == ["GitHub", "Mail"])

        // Cancel discards staged entries.
        _ = try await m.stageImport(content: Fixtures.plain2fas, fileName: "backup.2fas", password: nil)
        m.cancelImport()
        #expect(m.importSession == nil)
        #expect(try m.commitImport() == 0)
        #expect(m.codes.count == 2)

        // Selecting nothing commits nothing.
        _ = try await m.stageImport(content: Fixtures.plain2fas, fileName: "backup.2fas", password: nil)
        m.setImportSelectAll(false)
        #expect(try m.commitImport() == 0)
        #expect(m.codes.count == 2)

        // Locking drops a staged import.
        _ = try await m.stageImport(content: Fixtures.plain2fas, fileName: "backup.2fas", password: nil)
        m.lock()
        #expect(m.importSession == nil)
    }

    @Test func passwordProtected2fasImport() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let m = makeModel(dir)
        try await m.setupSystem()
        let file = try Fixtures.encrypted2fas(password: "s3cret")

        #expect(try await m.stageImport(content: file, fileName: "enc.2fas", password: nil) == .needsPassword)
        #expect(m.importSession == nil)
        #expect(try await m.submitImportPassword("wrong", fileName: "enc.2fas") == .wrongPassword)
        #expect(try await m.submitImportPassword("s3cret", fileName: "enc.2fas") == .staged)
        let s = try #require(m.importSession)
        #expect(s.candidates.map(\.issuer) == ["Enc", "Enc2"])
        #expect(try m.commitImport() == 2)
        #expect(m.codes.count == 2)
        // Pending content is gone after commit.
        await #expect(throws: AppError.self) { _ = try await m.submitImportPassword("s3cret", fileName: "enc.2fas") }

        await #expect(throws: VaultError.self) {
            _ = try await m.stageImport(content: "hello world", fileName: "x.txt", password: nil)
        }
    }

    @Test func totpMatchesIndependentComputationAndCopy() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let clock = TestClock(59)
        let m = makeModel(dir, security: sec, clock: clock)
        try await m.setupSystem()
        // RFC 6238 SHA1 test secret "12345678901234567890".
        let rfc = try m.addManual(manual("RFC", "6238", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", digits: 8))
        m.refreshCodes()
        #expect(m.codes.first?.code == "94287082")  // RFC 6238 Appendix B, T=59
        #expect(m.codes.first?.remainingSecs == 1)
        #expect(m.codes.first?.nextCode != nil)

        clock.set(1_111_111_109)
        m.refreshCodes()
        #expect(m.codes.first?.code == "07081804")

        // "Now" against an independent CryptoKit HMAC implementation.
        let t = Date().timeIntervalSince1970
        clock.set(t)
        m.refreshCodes()
        let secret = Data("12345678901234567890".utf8)
        #expect(m.codes.first?.code == referenceTOTP(secret: secret, unix: UInt64(t), digits: 8))

        try m.copy(rfc.id)
        #expect(sec.lastCopied == m.codes.first?.code)
        #expect(m.copiedId == rfc.id)
        #expect(sec.copied.last?.1 == m.settings?.clipboardClearSecs)
    }

    @Test func hotpCopyAdvancesCounter() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let m = makeModel(dir, security: sec)
        try await m.setupSystem()
        let h = try m.addManual(manual("HOTP", "x", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", type: .hotp))
        // RFC 4226 Appendix D: counter 0 -> 755224, 1 -> 287082
        #expect(m.codes.first?.code == "755224")
        #expect(m.codes.first?.remainingSecs == 0)
        try m.copy(h.id)
        #expect(sec.lastCopied == "755224")
        #expect(m.codes.first?.account.counter == 1)
        #expect(m.codes.first?.code == "287082")
    }

    @Test func idleAutoLockAndSleepLock() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let clock = TestClock(Date().timeIntervalSince1970)
        let m = makeModel(dir, clock: clock)
        try await m.setupSystem()
        try m.addManual(manual("A", "a", "JBSWY3DPEHPK3PXP"))
        var s = try #require(m.settings)
        s.autoLockSecs = 60
        s.lockOnSleep = false
        try m.updateSettings(s)
        #expect(m.settings?.autoLockSecs == 60)

        m.noteActivity()
        clock.advance(30)
        m.tick()
        #expect(m.status == .unlocked)
        m.systemWillSleepOrLock()  // lockOnSleep off
        #expect(m.status == .unlocked)

        clock.advance(31)
        let gen = m.lockGeneration
        m.tick()
        #expect(m.status == .locked)
        #expect(m.codes.isEmpty)
        #expect(m.lockGeneration == gen + 1)

        try await m.unlockWithSystem()
        s.lockOnSleep = true
        try m.updateSettings(s)
        m.systemWillSleepOrLock()
        #expect(m.status == .locked)
        #expect(m.codes.isEmpty)
    }

    @Test func accountEditingAndOrdering() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let m = makeModel(dir)
        try await m.setupSystem()
        let a = try m.addManual(manual("A", "a", "JBSWY3DPEHPK3PXP"))
        let b = try m.addManual(manual("B", "b", "GEZDGNBVGY3TQOJQ"))
        let c = try m.addManual(manual("C", "c", "MFRGGZDFMZTWQ2LK"))
        #expect(throws: VaultError.self) { try m.addManual(manual("A2", "dup", "JBSWY3DPEHPK3PXP")) }

        try m.reorder([c.id, a.id, b.id])
        #expect(m.codes.map(\.account.id) == [c.id, a.id, b.id])
        try m.update(b.id, issuer: "Bee", label: "bob", tags: ["work", "mail"], pinned: true)
        let filtered = AccountFilter.filter(m.codes, query: "")
        #expect(filtered.first?.account.id == b.id, "pinned first")
        #expect(AccountFilter.filter(m.codes, query: "work").map(\.account.id) == [b.id])
        #expect(AccountFilter.filter(m.codes, query: "bee BOB").count == 1)
        #expect(AccountFilter.filter(m.codes, query: "zzz").isEmpty)
        try m.setPinned(b.id, false)
        try m.delete(c.id)
        #expect(m.codes.map(\.account.id) == [a.id, b.id])
    }

    @Test func uriImportAndExport() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let sec = MemorySecurity()
        let m = makeModel(dir, security: sec)
        try await m.setupSystem()
        let added = try m.importURI("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        #expect(added.count == 1)
        #expect(throws: VaultError.self) { try m.importURI("https://example.com") }
        #expect(throws: AppError.self) { try m.importURI("   ") }

        let id = added[0].id
        let uri = try await m.exportURI(id, auth: .system)  // via keychain re-auth
        #expect(uri.hasPrefix("otpauth://totp/"))
        #expect(uri.contains("JBSWY3DPEHPK3PXP"))
        #expect(sec.loadCount == 1)
        let uri2 = try await m.exportURI(id, auth: .passphrase(PW))
        #expect(uri2 == uri)
        await #expect(throws: VaultError.WrongPassphrase) { _ = try await m.exportURI(id, auth: .passphrase("bad one")) }
        sec.nextLoadError = .Cancelled
        await #expect(throws: VaultError.Security(source: .Cancelled)) { _ = try await m.exportURI(id, auth: .system) }
    }

    @Test func qrImportThroughCoreDecoder() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let m = makeModel(dir)
        try await m.setupSystem()
        let qr = try #require(QRImage.makeQR("otpauth://totp/QR:carol?secret=MFRGGZDFMZTWQ2LK&issuer=QR"))
        let added = try await m.importQR(qr)
        #expect(added.map(\.issuer) == ["QR"])
        // Same QR again -> duplicate.
        await #expect(throws: VaultError.self) { _ = try await m.importQR(qr) }
        // Blank image -> QrNotFound.
        let blank = try #require(QRImage.makeQR("x")).cropping(to: CGRect(x: 0, y: 0, width: 4, height: 4))!
        await #expect(throws: VaultError.QrNotFound) { _ = try await m.importQR(blank) }
    }

    @Test func encryptedBackupRoundTripAndReset() async throws {
        let dir = TempDir(); defer { dir.cleanup() }
        let dir2 = TempDir(); defer { dir2.cleanup() }
        let sec = MemorySecurity()
        let m = makeModel(dir, security: sec)
        try await m.setupSystem()
        try m.addManual(manual("A", "a", "JBSWY3DPEHPK3PXP"))
        try m.addManual(manual("B", "b", "GEZDGNBVGY3TQOJQ"))
        let blob = try await m.exportBackup(passphrase: "backup pw")

        let m2 = makeModel(dir2)
        try await m2.setupPassphraseOnly("pass phrase 2")
        await #expect(throws: VaultError.self) { _ = try await m2.importBackup(blob, passphrase: "wrong") }
        #expect(try await m2.importBackup(blob, passphrase: "backup pw") == 2)
        #expect(m2.codes.count == 2)
        #expect(try await m2.importBackup(blob, passphrase: "backup pw") == 0, "duplicates skipped")

        try await m.resetVault()
        #expect(m.status == .uninitialized)
        #expect(m.codes.isEmpty)
        #expect(sec.keyCount == 0)
        #expect(!FileManager.default.fileExists(atPath: m.config.vaultURL.path))
    }

    @Test func configOverrides() {
        let c = AppConfig.resolve(arguments: ["app", "--vault-dir", "/tmp/x", "--keychain-service", "svc.test"],
                                  environment: ["D2FA_VAULT_DIR": "/tmp/env", "D2FA_KEYCHAIN_SERVICE": "env"])
        #expect(c.vaultDirectory.path == "/tmp/x")
        #expect(c.keychainService == "svc.test")
        #expect(c.vaultURL.lastPathComponent == "vault.d2fa")
        let e = AppConfig.resolve(arguments: ["app"], environment: ["D2FA_VAULT_DIR": "/tmp/env"])
        #expect(e.vaultDirectory.path == "/tmp/env" && e.keychainService == AppConfig.defaultKeychainService)
        #expect(e.isOverridden)
        let d = AppConfig.resolve(arguments: ["app"], environment: [:])
        #expect(d.vaultDirectory.path.hasSuffix("Library/Application Support/Desktop 2FA"))
        #expect(!d.isOverridden)
    }

    @Test func codeFormatting() {
        #expect(CodeFormat.grouped("123456") == "123 456")
        #expect(CodeFormat.grouped("12345678") == "1234 5678")
        #expect(CodeFormat.grouped("1234567") == "123 4567")
        #expect(CodeFormat.grouped("2BC4F") == "2BC4F")
        #expect(CodeFormat.spoken("123456") == "1 2 3, 4 5 6")
    }
}
