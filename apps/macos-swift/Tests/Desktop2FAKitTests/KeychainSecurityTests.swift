import AppKit
import Foundation
import Security
import Testing
import VaultFFI
@testable import Desktop2FAKit

/// Records gate calls; outcome is configurable. Never shows UI.
final class FakeAuthenticator: UserAuthenticator, @unchecked Sendable {
    private let lock = NSLock()
    private var _calls: [(String, Bool)] = []
    private var _result: SecurityError?
    var calls: [(String, Bool)] { lock.withLock { _calls } }
    func fail(with e: SecurityError?) { lock.withLock { _result = e } }
    func authenticate(reason: String, biometricOnly: Bool) throws {
        try lock.withLock {
            _calls.append((reason, biometricOnly))
            if let e = _result { throw e }
        }
    }
    func availableKind() -> BiometricKind { .touchId }
}

/// Uses the login keychain with a unique throwaway service name; every test
/// deletes what it created. Serialized so items never interleave.
@Suite("KeychainSecurity (login keychain, test service)", .serialized)
struct KeychainSecurityTests {
    let service = "local.desktop2fa.test.\(UUID().uuidString)"

    func cleanup() {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecMatchLimit as String: kSecMatchLimitAll]
        _ = SecItemDelete(q as CFDictionary)
    }

    func remainingItems() -> Int {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecReturnAttributes as String: true,
                                kSecMatchLimit as String: kSecMatchLimitAll]
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        return st == errSecSuccess ? ((out as? [Any])?.count ?? 0) : 0
    }

    @Test func storeLoadDeleteWithGate() throws {
        defer { cleanup() }
        let auth = FakeAuthenticator()
        let ks = KeychainSecurity(service: service, authenticator: auth,
                                  pasteboard: ConcealedPasteboard(name: .init("local.desktop2fa.test.unused")))
        let vid = UUID().uuidString.lowercased()
        let key = Data((0..<32).map { _ in UInt8.random(in: 0...255) })

        // Missing item -> NotFound, and the user is not prompted for nothing.
        #expect(throws: SecurityError.NotFound) { _ = try ks.loadMasterKey(vaultId: vid, promptReason: "r", authenticateUser: true) }
        #expect(auth.calls.isEmpty)

        try ks.storeMasterKey(vaultId: vid, key: key, requireBiometric: false)
        #expect(try ks.storedRequiresBiometric(vaultId: vid) == false)
        #expect(try ks.loadMasterKey(vaultId: vid, promptReason: "unlock test", authenticateUser: true) == key)
        #expect(auth.calls.count == 1)
        #expect(auth.calls[0].0 == "unlock test")
        #expect(auth.calls[0].1 == false, "password fallback allowed")

        // Replacing works (no errSecDuplicateItem) and honours requireBiometric.
        let key2 = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        try ks.storeMasterKey(vaultId: vid, key: key2, requireBiometric: true)
        #expect(try ks.storedRequiresBiometric(vaultId: vid) == true)
        #expect(try ks.loadMasterKey(vaultId: vid, promptReason: "r", authenticateUser: true) == key2)
        #expect(auth.calls.last?.1 == true, "biometrics-only policy requested")
        #expect(remainingItems() == 1)

        // Gate outcomes are mapped and stop before the secret is read.
        auth.fail(with: .Cancelled)
        #expect(throws: SecurityError.Cancelled) { _ = try ks.loadMasterKey(vaultId: vid, promptReason: "r", authenticateUser: true) }
        auth.fail(with: .AuthFailed)
        #expect(throws: SecurityError.AuthFailed) { _ = try ks.loadMasterKey(vaultId: vid, promptReason: "r", authenticateUser: true) }
        auth.fail(with: nil)

        try ks.deleteMasterKey(vaultId: vid)
        #expect(throws: SecurityError.NotFound) { try ks.deleteMasterKey(vaultId: vid) }
        #expect(throws: SecurityError.NotFound) { _ = try ks.loadMasterKey(vaultId: vid, promptReason: "r", authenticateUser: true) }
        #expect(remainingItems() == 0)
    }

    /// No-prompt mode: the adapter reads the key without ever calling the
    /// authenticator, through the engine as well; the default mode still does.
    @Test func noPromptNeverCallsAuthenticator() throws {
        defer { cleanup() }
        let dir = TempDir(); defer { dir.cleanup() }
        try FileManager.default.createDirectory(at: dir.url, withIntermediateDirectories: true)
        let auth = FakeAuthenticator()
        auth.fail(with: .Cancelled)  // any call would fail the unlock
        let ks = KeychainSecurity(service: service, authenticator: auth,
                                  pasteboard: ConcealedPasteboard(name: .init("local.desktop2fa.test.unused")))
        let vid = UUID().uuidString.lowercased()
        #expect(throws: SecurityError.NotFound) {
            _ = try ks.loadMasterKey(vaultId: vid, promptReason: "r", authenticateUser: false)
        }
        let key = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        try ks.storeMasterKey(vaultId: vid, key: key, requireBiometric: false)
        #expect(try ks.loadMasterKey(vaultId: vid, promptReason: "r", authenticateUser: false) == key)
        try ks.deleteMasterKey(vaultId: vid)

        let engine = try VaultEngine(vaultPath: dir.url.appendingPathComponent("vault.d2fa").path, security: ks)
        try engine.initialize(mode: .keystoreNoPrompt, vaultPassphrase: "test passphrase", appPassword: nil, requireBiometric: false)
        #expect(remainingItems() == 1)
        let acct = try engine.importUri(uri: "otpauth://totp/A:a?secret=JBSWY3DPEHPK3PXP").first!
        engine.lock()
        try engine.unlock(promptReason: "unlock")
        #expect(engine.status() == .unlocked)
        _ = try engine.exportAccountUri(accountId: acct.id, authReason: "export")
        #expect(auth.calls.isEmpty, "authenticator never called in no-prompt mode")

        // Switching to the default mode brings the gate back.
        try engine.setUnlockMode(mode: .keystore, vaultPassphrase: nil, newAppPassword: nil, requireBiometric: false)
        engine.lock()
        #expect(throws: VaultError.Security(source: .Cancelled)) { try engine.unlock(promptReason: "unlock") }
        #expect(auth.calls.count == 1)
        auth.fail(with: nil)
        try engine.unlock(promptReason: "unlock")
        #expect(auth.calls.count == 2)
        // ...and turning it off again needs the vault passphrase (not the gate).
        #expect(throws: VaultError.PassphraseRequired) {
            try engine.setUnlockMode(mode: .keystoreNoPrompt, vaultPassphrase: nil, newAppPassword: nil, requireBiometric: false)
        }
        try engine.setUnlockMode(mode: .keystoreNoPrompt, vaultPassphrase: "test passphrase", newAppPassword: nil,
                                 requireBiometric: false)
        #expect(auth.calls.count == 2)
        engine.lock()
        try engine.unlock(promptReason: "unlock")
        #expect(auth.calls.count == 2)

        // App-password mode against the real keychain: the authenticator is never called,
        // and a wrong password leaves the vault locked.
        try engine.setUnlockMode(mode: .keystoreAppPassword, vaultPassphrase: "test passphrase", newAppPassword: "1234",
                                 requireBiometric: false)
        #expect(remainingItems() == 1)
        engine.lock()
        #expect(throws: VaultError.WrongAppPassword) { try engine.unlockWithAppPassword(appPassword: "0000") }
        #expect(engine.status() == .locked)
        try engine.unlockWithAppPassword(appPassword: "1234")
        #expect(engine.status() == .unlocked)
        #expect(auth.calls.count == 2)
        #expect(ks.keystoreIsolation() == .perApp)
        try engine.reset()
        #expect(remainingItems() == 0)
    }

    @Test func itemIsNotSynchronizableAndInFileKeychain() throws {
        defer { cleanup() }
        let ks = KeychainSecurity(service: service, authenticator: FakeAuthenticator(),
                                  pasteboard: ConcealedPasteboard(name: .init("local.desktop2fa.test.unused")))
        let vid = UUID().uuidString.lowercased()
        try ks.storeMasterKey(vaultId: vid, key: Data(repeating: 7, count: 32), requireBiometric: false)
        // Present in the file-based keychain...
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service, kSecAttrAccount as String: vid,
                                kSecUseDataProtectionKeychain as String: false,
                                kSecReturnAttributes as String: true]
        var out: CFTypeRef?
        #expect(SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess)
        let attrs = try #require(out as? [String: Any])
        #expect((attrs[kSecAttrSynchronizable as String] as? Bool ?? false) == false)
        #expect(attrs[kSecAttrLabel as String] as? String == "Desktop 2FA vault key")
        // ...and not in the Data Protection keychain.
        var q2 = q
        q2[kSecUseDataProtectionKeychain as String] = true
        #expect(SecItemCopyMatching(q2 as CFDictionary, nil) != errSecSuccess)
        try ks.deleteMasterKey(vaultId: vid)
    }

    /// Inspects the ACL the default SecItemAdd produces (legacy SecAccess APIs,
    /// read-only; no secret is read). Expect: decrypt restricted to the creating
    /// executable, a `cdhash:` partition (no team ID), ChangeACL needs a prompt.
    @Test func defaultAclRestrictsDecryptToCreator() throws {
        defer { cleanup() }
        let ks = KeychainSecurity(service: service, authenticator: FakeAuthenticator(),
                                  pasteboard: ConcealedPasteboard(name: .init("local.desktop2fa.test.unused")))
        let vid = UUID().uuidString.lowercased()
        try ks.storeMasterKey(vaultId: vid, key: Data(repeating: 1, count: 32), requireBiometric: false)
        let acl = try KeychainACLDump.describe(service: service, account: vid)
        for line in acl.lines { print("ACL:", line) }
        let decrypt = try #require(acl.entries.first { $0.auths.contains("ACLAuthorizationDecrypt") })
        #expect(decrypt.apps?.count == 1, "decrypt limited to exactly one trusted application")
        #expect(decrypt.apps?.first?.hasSuffix("Desktop2FAPackageTests.xctest/Contents/MacOS/Desktop2FAPackageTests") == true
                || decrypt.apps?.first?.contains("swiftpm-testing-helper") == true
                || decrypt.apps?.first?.contains("xctest") == true)
        #expect(acl.partitions.count == 1)
        #expect(acl.partitions.first?.hasPrefix("cdhash:") == true)
        let change = try #require(acl.entries.first { $0.auths.contains("ACLAuthorizationChangeACL") })
        #expect(change.apps?.isEmpty == true, "changing the ACL always needs user confirmation")
        try ks.deleteMasterKey(vaultId: vid)
    }

    @Test func engineUsesKeychainAdapterEndToEnd() throws {
        defer { cleanup() }
        let dir = TempDir(); defer { dir.cleanup() }
        try FileManager.default.createDirectory(at: dir.url, withIntermediateDirectories: true)
        let auth = FakeAuthenticator()
        let ks = KeychainSecurity(service: service, authenticator: auth,
                                  pasteboard: ConcealedPasteboard(name: .init("local.desktop2fa.test.unused")))
        let engine = try VaultEngine(vaultPath: dir.url.appendingPathComponent("vault.d2fa").path, security: ks)
        try engine.initialize(mode: .keystore, vaultPassphrase: "test passphrase", appPassword: nil, requireBiometric: false)
        #expect(remainingItems() == 1)
        engine.lock()
        try engine.unlock(promptReason: "unlock")
        #expect(engine.status() == .unlocked)
        engine.lock()
        auth.fail(with: .Cancelled)
        #expect(throws: VaultError.Security(source: .Cancelled)) { try engine.unlock(promptReason: "unlock") }
        #expect(engine.status() == .locked)
        auth.fail(with: nil)
        try engine.unlock(promptReason: "unlock")
        try engine.reset()
        #expect(remainingItems() == 0, "reset deletes the keychain item")
    }
}

@MainActor
@Suite("ConcealedPasteboard (private named pasteboard)", .serialized)
struct PasteboardTests {
    @Test func concealedTypesAndConditionalClear() async throws {
        let name = NSPasteboard.Name("local.desktop2fa.test.\(UUID().uuidString)")
        let pb = NSPasteboard(name: name)
        defer { pb.releaseGlobally() }
        let cp = ConcealedPasteboard(name: name)

        // No auto-clear.
        try cp.copy("123456", clearAfter: 0)
        #expect(pb.string(forType: .string) == "123456")
        let types = pb.types ?? []
        #expect(types.contains(ConcealedPasteboard.concealedType))
        #expect(types.contains(ConcealedPasteboard.transientType))

        // Cleared after the delay when untouched.
        try cp.copy("654321", clearAfter: 0.3)
        try await Task.sleep(for: .milliseconds(700))
        #expect(pb.string(forType: .string) == nil)

        // Not cleared if someone else wrote in the meantime.
        try cp.copy("111222", clearAfter: 0.3)
        pb.clearContents()
        pb.setString("user text", forType: .string)
        try await Task.sleep(for: .milliseconds(700))
        #expect(pb.string(forType: .string) == "user text")

        // Copy from a background thread (as the engine callback may do).
        try await Task.detached { try cp.copy("999000", clearAfter: 0) }.value
        #expect(pb.string(forType: .string) == "999000")
    }
}
