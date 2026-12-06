import Foundation
import VaultFFI

/// User-facing text for engine / adapter errors. (The generated
/// `localizedDescription` is a debug dump, never show it.) Messages never
/// include secrets: the engine's error payloads are reasons, not data.
public enum ErrorText {
    /// nil = say nothing (the user cancelled).
    public static func message(for error: Error) -> String? {
        if let e = error as? VaultError { return message(for: e) }
        if let e = error as? SecurityError { return message(for: e) }
        if let e = error as? AppError { return e.message }
        if error is CancellationError { return nil }
        return (error as NSError).localizedDescription
    }

    public static func isCancellation(_ error: Error) -> Bool {
        if case .Security(source: .Cancelled)? = error as? VaultError { return true }
        if case .Cancelled? = error as? SecurityError { return true }
        return error is CancellationError
    }

    public static func message(for e: SecurityError) -> String? {
        switch e {
        case .Cancelled: return nil
        case .AuthFailed: return "Authentication failed."
        case .NotFound: return "The vault key is missing from your keychain. Unlock with your vault passphrase to restore it."
        case .Unavailable(let detail): return "The keychain or Touch ID is unavailable: \(detail)"
        case .ClipboardFailed: return "Could not copy to the clipboard."
        }
    }

    public static func message(for e: VaultError) -> String? {
        switch e {
        case .Locked: return "The vault is locked."
        case .AlreadyInitialized: return "A vault already exists."
        case .NotFound: return "That account no longer exists."
        case .CorruptedOrWrongKey: return "The vault could not be decrypted. The file may be damaged or the key is wrong."
        case .InvalidUri(let reason): return "That is not a valid otpauth link (\(reason))."
        case .QrNotFound: return "No QR code was found in the image."
        case .DuplicateAccount(let issuer, let label):
            let name = [issuer, label].filter { !$0.isEmpty }.joined(separator: " – ")
            return "This account is already in your vault\(name.isEmpty ? "" : ": \(name)")."
        case .Security(let source): return message(for: source)
        case .Io(let detail): return "Could not read or write the vault file (\(detail))."
        case .NotInitialized: return "No vault has been set up yet."
        case .InvalidInput(let reason): return "Invalid input: \(reason)."
        case .UnsupportedFormat: return "The vault file has an unsupported or damaged format."
        case .Conflict: return "The vault file was changed by another process. Lock and unlock to reload it."
        case .UnsupportedImportFile(let reason): return "This file can't be imported: \(reason)."
        case .ImportPasswordRequired: return "This backup is password protected."
        case .ImportWrongPassword: return "Wrong password for this backup."
        case .VaultPassphraseNotSet: return "This vault has no vault passphrase yet. Set one first."
        case .WrongPassphrase: return "Wrong vault passphrase."
        case .PassphraseRequired: return "Enter your vault passphrase."
        case .AppPasswordRequired: return "Enter your app password."
        case .WrongAppPassword: return "Wrong app password."
        }
    }
}

/// App-level errors (not from the engine).
public struct AppError: Error, Equatable, Sendable {
    public let message: String
    public init(_ message: String) { self.message = message }
}
