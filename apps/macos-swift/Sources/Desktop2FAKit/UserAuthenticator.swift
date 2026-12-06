import Foundation
import LocalAuthentication
import VaultFFI

/// The user-presence gate run before the master key is read from the keychain.
/// Injectable so tests can bypass it. Implementations may block (Touch ID
/// prompt); they are only ever called off the main thread.
public protocol UserAuthenticator: Sendable {
    /// Throws `SecurityError.Cancelled`, `.AuthFailed` or `.Unavailable`.
    func authenticate(reason: String, biometricOnly: Bool) throws
    func availableKind() -> BiometricKind
}

/// LocalAuthentication-backed gate: Touch ID with fallback to the login
/// password (`.deviceOwnerAuthentication`), or Touch ID only
/// (`.deviceOwnerAuthenticationWithBiometrics`) when the vault asks for it.
public struct LocalAuthenticator: UserAuthenticator {
    public init() {}

    public func availableKind() -> BiometricKind {
        let ctx = LAContext()
        var err: NSError?
        if ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err), ctx.biometryType == .touchID {
            return .touchId
        }
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) {
            return .systemPassword
        }
        return .none
    }

    public func authenticate(reason: String, biometricOnly: Bool) throws {
        let ctx = LAContext()
        // Biometrics-only: hide the "Enter Password" fallback button rather than
        // returning `.userFallback` (that would quietly weaken the requirement).
        if biometricOnly { ctx.localizedFallbackTitle = "" }
        let policy: LAPolicy = biometricOnly ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
        var canErr: NSError?
        guard ctx.canEvaluatePolicy(policy, error: &canErr) else {
            throw Self.map(canErr, biometricOnly: biometricOnly)
        }
        let box = ResultBox()
        let sem = DispatchSemaphore(value: 0)
        ctx.evaluatePolicy(policy, localizedReason: reason.isEmpty ? "unlock Desktop 2FA" : reason) { ok, error in
            box.set(ok ? nil : Self.map(error as NSError?, biometricOnly: biometricOnly))
            sem.signal()
        }
        sem.wait()
        if let e = box.get() { throw e }
    }

    static func map(_ error: NSError?, biometricOnly: Bool) -> SecurityError {
        guard let error, error.domain == LAError.errorDomain, let code = LAError.Code(rawValue: error.code) else {
            return .AuthFailed
        }
        switch code {
        case .userCancel, .appCancel, .systemCancel, .userFallback:
            return .Cancelled
        case .authenticationFailed:
            return .AuthFailed
        case .biometryNotAvailable, .biometryNotEnrolled, .biometryNotPaired, .biometryDisconnected:
            return .Unavailable(detail: biometricOnly
                ? "This vault requires Touch ID, which is not available right now."
                : "Touch ID is not available.")
        case .biometryLockout:
            return .Unavailable(detail: "Touch ID is locked out. Unlock your Mac with your password and try again.")
        case .passcodeNotSet:
            return .Unavailable(detail: "This Mac has no login password set.")
        case .notInteractive:
            return .Unavailable(detail: "Authentication UI is not available.")
        default:
            return .AuthFailed
        }
    }
}

/// Tiny lock-protected box to hand a result out of a completion handler.
final class ResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: SecurityError?
    func set(_ v: SecurityError?) { lock.lock(); value = v; lock.unlock() }
    func get() -> SecurityError? { lock.lock(); defer { lock.unlock() }; return value }
}
