import Foundation

/// Where the vault lives and which keychain service holds its master key.
///
/// Overrides (for development / testing, so a real vault is never touched):
///   * launch arguments `--vault-dir PATH` and `--keychain-service NAME`
///   * environment `D2FA_VAULT_DIR` and `D2FA_KEYCHAIN_SERVICE`
/// Launch arguments win over the environment.
public struct AppConfig: Sendable, Equatable {
    public static let defaultKeychainService = "local.desktop2fa.app.vault-key"
    public static let vaultFileName = "vault.d2fa"

    public var vaultDirectory: URL
    public var keychainService: String
    /// True when either value came from an override (shown in the UI as a hint).
    public var isOverridden: Bool

    public var vaultURL: URL { vaultDirectory.appendingPathComponent(Self.vaultFileName, isDirectory: false) }

    public init(vaultDirectory: URL, keychainService: String, isOverridden: Bool = true) {
        self.vaultDirectory = vaultDirectory
        self.keychainService = keychainService
        self.isOverridden = isOverridden
    }

    public static func defaultVaultDirectory() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("Desktop 2FA", isDirectory: true)
    }

    public static func resolve(
        arguments: [String] = CommandLine.arguments,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> AppConfig {
        func arg(_ name: String) -> String? {
            guard let i = arguments.firstIndex(of: name), i + 1 < arguments.count else { return nil }
            let v = arguments[i + 1]
            return v.isEmpty ? nil : v
        }
        func env(_ name: String) -> String? {
            guard let v = environment[name], !v.isEmpty else { return nil }
            return v
        }
        let dir = arg("--vault-dir") ?? env("D2FA_VAULT_DIR")
        let service = arg("--keychain-service") ?? env("D2FA_KEYCHAIN_SERVICE")
        return AppConfig(
            vaultDirectory: dir.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath, isDirectory: true) }
                ?? defaultVaultDirectory(),
            keychainService: service ?? defaultKeychainService,
            isOverridden: dir != nil || service != nil
        )
    }

    /// Create the vault directory (0700) or tighten its permissions.
    public func prepareVaultDirectory() throws {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        if fm.fileExists(atPath: vaultDirectory.path, isDirectory: &isDir) {
            guard isDir.boolValue else {
                throw CocoaError(.fileWriteFileExists, userInfo: [NSFilePathErrorKey: vaultDirectory.path])
            }
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: vaultDirectory.path)
        } else {
            try fm.createDirectory(at: vaultDirectory, withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
        }
    }
}
