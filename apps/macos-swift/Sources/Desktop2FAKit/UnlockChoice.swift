import Foundation
import VaultFFI

/// "When opening the app" (only with the system keychain).
public enum OpenGate: String, CaseIterable, Hashable, Sendable {
    /// Don't ask: opens for anyone using your account (`keystoreNoPrompt`).
    case none
    /// System authentication: Touch ID / login password on macOS (`keystore`).
    case system
    /// A separate app password, checked by the engine (`keystoreAppPassword`).
    case appPassword
}

/// The user's two switches, mapped onto the engine's `UnlockMode`. The vault
/// passphrase is always there and is not part of the choice.
public struct UnlockChoice: Equatable, Hashable, Sendable {
    public var useKeychain: Bool
    /// Remembered (and shown greyed) while the keychain is off.
    public var gate: OpenGate

    public init(useKeychain: Bool, gate: OpenGate) {
        self.useKeychain = useKeychain
        self.gate = gate
    }

    public init(mode: UnlockMode, fallbackGate: OpenGate = .system) {
        switch mode {
        case .passphraseOnly: self.init(useKeychain: false, gate: fallbackGate)
        case .keystore: self.init(useKeychain: true, gate: .system)
        case .keystoreNoPrompt: self.init(useKeychain: true, gate: .none)
        case .keystoreAppPassword: self.init(useKeychain: true, gate: .appPassword)
        }
    }

    public var mode: UnlockMode {
        guard useKeychain else { return .passphraseOnly }
        switch gate {
        case .none: return .keystoreNoPrompt
        case .system: return .keystore
        case .appPassword: return .keystoreAppPassword
        }
    }

    /// First-run default: keychain on, system authentication; if the platform
    /// has no usable system authentication, the app password (never silently
    /// "don't ask").
    public static func defaultChoice(systemAuth: BiometricKind) -> UnlockChoice {
        UnlockChoice(useKeychain: true, gate: PlatformText.systemAuthAvailable(systemAuth) ? .system : .appPassword)
    }
}

/// All platform-specific nouns and the help text, in one place, so another
/// shell only has to change this file's strings. Worded for macOS.
public enum PlatformText {
    /// Short name of the OS keystore, as used in "Use system keychain".
    public static let keychainSwitch = "Use system keychain"
    /// Where the key goes, in a sentence.
    public static let keychainLong = "your macOS login keychain"
    public static let computer = "Mac"
    /// The system authentication in a sentence (help text).
    public static let systemAuthGeneric = "Touch ID or your login password"

    public static func systemAuthAvailable(_ kind: BiometricKind) -> Bool { kind != .none }

    /// Label of the "system authentication" choice for `kind`.
    public static func systemAuthName(_ kind: BiometricKind) -> String {
        switch kind {
        case .touchId: "Touch ID or login password"
        case .systemPassword: "Login password"
        case .windowsHello: "Windows Hello"
        case .polkitFingerprint: "Fingerprint or login password"
        case .none: "Touch ID or login password"
        }
    }

    public static func gateTitle(_ gate: OpenGate, _ kind: BiometricKind) -> String {
        switch gate {
        case .none: "Don't ask"
        case .system: systemAuthName(kind)
        case .appPassword: "App password"
        }
    }

    public static func gateCaption(_ gate: OpenGate, _ kind: BiometricKind) -> String {
        switch gate {
        case .none: "Opens for anyone using your account."
        case .system: systemAuthAvailable(kind)
            ? "Asks for \(kind == .touchId ? "your fingerprint or login password" : "your login password") each time."
            : "Not available on this \(computer)."
        case .appPassword: "A separate password for this app."
        }
    }

    public static let gateGroupTitle = "When opening the app"

    // MARK: Tooltips

    public static let vaultPassphraseHelp =
        "Encrypts your vault and always opens it, on any \(computer). It is never stored and can't be recovered."
    public static let keychainHelp =
        "Keep the vault key in \(keychainLong) so you don't type the passphrase each time."
    public static func gateHelp(_ gate: OpenGate, _ kind: BiometricKind) -> String {
        switch gate {
        case .none: "Open without asking. Anyone using your \(computer) account can see your codes."
        case .system: "Ask for \(systemAuthName(kind).lowercased()) before opening. A lock on the app, not encryption."
        case .appPassword: "Ask for a separate app password before opening. A lock on the app, not encryption."
        }
    }

    /// Shown next to the keychain switch when other programs running as the
    /// user could read the key (never on macOS today).
    public static let userSessionKeystoreWarning =
        "Any program running under your account can read the key from this keystore. Less secure against malware."

    // MARK: Help popover

    public static let helpTitle = "How unlocking works"
    /// (heading, body) paragraphs.
    public static let helpParagraphs: [(String, String)] = [
        ("Vault passphrase",
         "Always required. It encrypts your vault and can always open it, on this or any \(computer). It is never stored; if you forget it, it can't be recovered."),
        ("System keychain (optional)",
         "Keeps the vault key in \(keychainLong) so you don't type the passphrase each time. The key is available to this app whenever you're logged in to this \(computer). Off: nothing is stored, and you type the passphrase every time."),
        ("When opening the app (with keychain only)",
         "Ask for \(systemAuthGeneric), or for a separate app password. This is a lock on the app, not extra encryption: it stops someone else at your unlocked \(computer). \u{201C}Don't ask\u{201D} opens it for anyone using your account."),
    ]
}

/// Growing delay after wrong app passwords (in memory only; resets on success
/// or app restart). Two free attempts, then 2, 4, 8, … seconds, at most 60.
public struct AttemptThrottle: Equatable, Sendable {
    public private(set) var failures = 0
    public private(set) var notBefore: Date?

    public init() {}

    public static func delay(afterFailures n: Int) -> TimeInterval {
        n < 3 ? 0 : min(60, pow(2, Double(n - 2)))
    }

    public mutating func recordFailure(now: Date) {
        failures += 1
        let d = Self.delay(afterFailures: failures)
        notBefore = d > 0 ? now.addingTimeInterval(d) : nil
    }

    public mutating func reset() {
        failures = 0
        notBefore = nil
    }

    /// Seconds to wait before the next attempt (0 = allowed now).
    public func remaining(now: Date) -> TimeInterval {
        guard let notBefore else { return 0 }
        return max(0, notBefore.timeIntervalSince(now))
    }
}
