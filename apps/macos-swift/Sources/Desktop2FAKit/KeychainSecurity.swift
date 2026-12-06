import Foundation
import Security
import VaultFFI
import os

/// macOS `PlatformSecurity`: the vault master key (VMK) lives in the login
/// keychain (file-based keychain; no Data Protection keychain, which would need
/// a provisioning profile / team ID) as a non-synchronizable generic password
/// (service = configurable, account = vault id).
///
/// Access control: we rely on the keychain's default ACL, which lets only the
/// creating app read the secret silently. When the engine asks for it
/// (`authenticateUser`, i.e. the "Touch ID or login password" mode), reading is
/// gated by LocalAuthentication first (Touch ID, falling back to the login
/// password). In no-prompt and app-password modes the authenticator is never
/// called (the engine checks the app password itself).
///
/// `requireBiometric` is stored as an item attribute (`kSecAttrGeneric`) and,
/// when set, the gate uses the biometrics-only policy. This is enforced by
/// this app, not by the keychain (that would need Secure Enclave access control,
/// which requires an Apple team ID).
///
/// All methods may be called on any thread and may block; never call them on
/// the main thread.
public final class KeychainSecurity: PlatformSecurity, @unchecked Sendable {
    // @unchecked: all stored properties are immutable and themselves thread-safe.
    public let service: String
    let authenticator: UserAuthenticator
    let pasteboard: ConcealedPasteboard
    private static let log = Logger(subsystem: "local.desktop2fa.app", category: "keychain")

    static let flagBiometric = Data("d2fa:bio=1".utf8)
    static let flagNone = Data("d2fa:bio=0".utf8)

    public init(service: String,
                authenticator: UserAuthenticator = LocalAuthenticator(),
                pasteboard: ConcealedPasteboard = ConcealedPasteboard()) {
        self.service = service
        self.authenticator = authenticator
        self.pasteboard = pasteboard
    }

    private func baseQuery(_ vaultId: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: vaultId,
            // Explicitly the file-based (login) keychain.
            kSecUseDataProtectionKeychain as String: false,
        ]
    }

    // MARK: PlatformSecurity

    public func storeMasterKey(vaultId: String, key: Data, requireBiometric: Bool) throws {
        // Replace any stale entry (SecItemAdd fails with errSecDuplicateItem otherwise).
        let del = SecItemDelete(baseQuery(vaultId) as CFDictionary)
        if del != errSecSuccess && del != errSecItemNotFound {
            throw Self.mapStatus(del, op: "delete old key")
        }
        var q = baseQuery(vaultId)
        q[kSecValueData as String] = key
        q[kSecAttrSynchronizable as String] = kCFBooleanFalse
        q[kSecAttrLabel as String] = "Desktop 2FA vault key"
        q[kSecAttrDescription as String] = "Desktop 2FA vault master key"
        q[kSecAttrGeneric as String] = requireBiometric ? Self.flagBiometric : Self.flagNone
        let st = SecItemAdd(q as CFDictionary, nil)
        guard st == errSecSuccess else { throw Self.mapStatus(st, op: "store key") }
        Self.log.info("stored vault key (requireBiometric=\(requireBiometric, privacy: .public))")
    }

    public func loadMasterKey(vaultId: String, promptReason: String, authenticateUser: Bool) throws -> Data {
        // 1. Attributes only (no secret, no prompt): existence + biometric flag.
        //    Done in both modes so a missing item fails as NotFound before anything else.
        let bio = try storedRequiresBiometric(vaultId: vaultId)
        // 2. User presence gate, before the secret is read (skipped in no-prompt mode).
        if authenticateUser {
            try authenticator.authenticate(reason: promptReason, biometricOnly: bio)
        }
        // 3. Read the secret. (After a rebuild of the app the keychain itself may
        //    additionally ask for the login keychain password; see README.)
        var q = baseQuery(vaultId)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        guard st == errSecSuccess, let data = out as? Data else { throw Self.mapStatus(st, op: "read key") }
        return data
    }

    public func deleteMasterKey(vaultId: String) throws {
        let st = SecItemDelete(baseQuery(vaultId) as CFDictionary)
        guard st == errSecSuccess else { throw Self.mapStatus(st, op: "delete key") }
    }

    public func biometricAvailable() -> BiometricKind {
        authenticator.availableKind()
    }

    /// The login keychain item's default ACL lets only the app build that
    /// created it read it silently; other programs get a keychain dialog.
    public func keystoreIsolation() -> KeystoreIsolation {
        .perApp
    }

    public func copyConcealed(text: String, clearAfterSecs: UInt32) throws {
        try pasteboard.copy(text, clearAfter: TimeInterval(clearAfterSecs))
    }

    // MARK: helpers

    /// Whether the stored key was saved with "require Touch ID". Reads only
    /// attributes (never the secret). Throws `.NotFound` if there is no key.
    public func storedRequiresBiometric(vaultId: String) throws -> Bool {
        var q = baseQuery(vaultId)
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        guard st == errSecSuccess, let attrs = out as? [String: Any] else { throw Self.mapStatus(st, op: "find key") }
        return (attrs[kSecAttrGeneric as String] as? Data) == Self.flagBiometric
    }

    static func mapStatus(_ st: OSStatus, op: String) -> SecurityError {
        switch st {
        case errSecItemNotFound:
            return .NotFound
        case errSecUserCanceled:
            return .Cancelled
        case errSecAuthFailed:
            return .AuthFailed
        default:
            let msg = (SecCopyErrorMessageString(st, nil) as String?) ?? "OSStatus \(st)"
            log.error("keychain \(op, privacy: .public) failed: \(st, privacy: .public)")
            return .Unavailable(detail: "\(op): \(msg) (\(st))")
        }
    }
}
