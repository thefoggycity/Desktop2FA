import AppKit
import CommonCrypto
import CryptoKit
import Foundation
import VaultFFI
@testable import Desktop2FAKit

/// In-memory `PlatformSecurity` double (no keychain, no prompts, no clipboard).
final class MemorySecurity: PlatformSecurity, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: (Data, Bool)] = [:]
    private(set) var copied: [(String, UInt32)] = []
    private(set) var loadCount = 0
    /// `authenticateUser` of every load, in order.
    private(set) var authRequests: [Bool] = []
    var nextLoadError: SecurityError?

    func storeMasterKey(vaultId: String, key: Data, requireBiometric: Bool) throws {
        lock.withLock { keys[vaultId] = (key, requireBiometric) }
    }
    func loadMasterKey(vaultId: String, promptReason: String, authenticateUser: Bool) throws -> Data {
        try lock.withLock {
            loadCount += 1
            authRequests.append(authenticateUser)
            if let e = nextLoadError { nextLoadError = nil; throw e }
            guard let k = keys[vaultId] else { throw SecurityError.NotFound }
            return k.0
        }
    }
    func deleteMasterKey(vaultId: String) throws {
        try lock.withLock {
            guard keys.removeValue(forKey: vaultId) != nil else { throw SecurityError.NotFound }
        }
    }
    var systemAuth: BiometricKind = .touchId
    var isolation: KeystoreIsolation = .perApp
    func biometricAvailable() -> BiometricKind { lock.withLock { systemAuth } }
    func keystoreIsolation() -> KeystoreIsolation { lock.withLock { isolation } }
    func copyConcealed(text: String, clearAfterSecs: UInt32) throws {
        lock.withLock { copied.append((text, clearAfterSecs)) }
    }
    var keyCount: Int { lock.withLock { keys.count } }
    func putKey(_ id: String, _ key: Data, biometric: Bool = false) { lock.withLock { keys[id] = (key, biometric) } }
    func requireBiometric(_ id: String) -> Bool? { lock.withLock { keys[id]?.1 } }
    var lastCopied: String? { lock.withLock { copied.last?.0 } }
}

/// Settable clock for the model.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var t: Date
    init(_ unix: TimeInterval) { t = Date(timeIntervalSince1970: unix) }
    var now: Date { lock.withLock { t } }
    func set(_ unix: TimeInterval) { lock.withLock { t = Date(timeIntervalSince1970: unix) } }
    func advance(_ s: TimeInterval) { lock.withLock { t = t.addingTimeInterval(s) } }
}

/// A unique temporary directory removed by `cleanup()`.
struct TempDir {
    let url: URL
    init() {
        let base = ProcessInfo.processInfo.environment["D2FA_TEST_TMP"].map { URL(fileURLWithPath: $0) }
            ?? FileManager.default.temporaryDirectory
        url = base.appendingPathComponent("d2fa-test-\(UUID().uuidString)", isDirectory: true)
    }
    func cleanup() { try? FileManager.default.removeItem(at: url) }
}

@MainActor
func makeModel(_ dir: TempDir, security: MemorySecurity = MemorySecurity(), clock: TestClock? = nil) -> VaultModel {
    let cfg = AppConfig(vaultDirectory: dir.url, keychainService: "unused.test")
    if let clock {
        return VaultModel(config: cfg, security: security, clock: { clock.now })
    }
    return VaultModel(config: cfg, security: security)
}

func manual(_ issuer: String, _ label: String, _ secret: String, type: OtpTypeDto = .totp,
            algo: HashAlgorithmDto = .sha1, digits: UInt8 = 6, period: UInt32 = 30) -> ManualAccountInput {
    ManualAccountInput(issuer: issuer, label: label, base32Secret: secret, otpType: type, algorithm: algo,
                       digits: digits, period: period, counter: 0, tags: [])
}

/// Independent RFC 6238 TOTP (CryptoKit HMAC) for cross-checking the core.
func referenceTOTP(secret: Data, unix: UInt64, period: UInt64 = 30, digits: Int = 6) -> String {
    var counter = (unix / period).bigEndian
    let msg = Data(bytes: &counter, count: 8)
    let mac = Data(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: SymmetricKey(data: secret)))
    let off = Int(mac[mac.count - 1] & 0x0f)
    let bin = (UInt32(mac[off] & 0x7f) << 24) | (UInt32(mac[off + 1]) << 16) | (UInt32(mac[off + 2]) << 8)
        | UInt32(mac[off + 3])
    var mod: UInt32 = 1
    for _ in 0..<digits { mod *= 10 }
    let s = String(bin % mod)
    return String(repeating: "0", count: digits - s.count) + s
}

enum Fixtures {
    /// A plain 2FAS backup with 3 services (schema as exported by the 2FAS app).
    static let plain2fas = """
    {
      "services": [
        {"name": "GitHub", "secret": "JBSWY3DPEHPK3PXP",
         "otp": {"label": "GitHub:alice", "account": "alice", "issuer": "GitHub", "digits": 6, "period": 30,
                 "algorithm": "SHA1", "tokenType": "TOTP"}, "order": {"position": 0}},
        {"name": "Mail", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
         "otp": {"account": "bob@example.com", "issuer": "Mail", "digits": 8, "period": 30,
                 "algorithm": "SHA256", "tokenType": "TOTP"}, "order": {"position": 1}},
        {"name": "Counter", "secret": "MFRGGZDFMZTWQ2LK",
         "otp": {"account": "carol", "issuer": "Counter", "digits": 6, "counter": 5, "tokenType": "HOTP"},
         "order": {"position": 2}}
      ],
      "groups": [], "updatedAt": 1700000000000, "schemaVersion": 4, "appVersionCode": 5000000,
      "appVersionName": "5.0.0", "appOrigin": "android"
    }
    """

    static let encryptedServices = """
    [{"name":"Enc","secret":"KRSXG5CTMVRXEZLU","otp":{"account":"dave","issuer":"Enc","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}},
     {"name":"Enc2","secret":"ONSWG4TFORSXG5DF","otp":{"account":"erin","issuer":"Enc2","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}}]
    """

    /// Encrypted 2FAS backup like the 2FAS app writes it:
    /// "b64(ct||tag):b64(salt):b64(iv)", PBKDF2-HMAC-SHA256 10 000 rounds, AES-256-GCM.
    static func encrypted2fas(password: String) throws -> String {
        let salt = Data((0..<256).map { _ in UInt8.random(in: 0...255) })
        var key = Data(count: 32)
        let pw = Array(password.utf8)
        let st = key.withUnsafeMutableBytes { kb in
            salt.withUnsafeBytes { sb in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw.map { CChar(bitPattern: $0) }, pw.count,
                                     sb.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                     CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 10_000,
                                     kb.bindMemory(to: UInt8.self).baseAddress, 32)
            }
        }
        precondition(st == kCCSuccess)
        let nonce = try AES.GCM.Nonce(data: Data((0..<12).map { _ in UInt8.random(in: 0...255) }))
        let box = try AES.GCM.seal(Data(encryptedServices.utf8), using: SymmetricKey(data: key), nonce: nonce)
        let field = [box.ciphertext + box.tag, salt, Data(nonce)].map { $0.base64EncodedString() }
            .joined(separator: ":")
        return """
        {"services": [], "servicesEncrypted": "\(field)", "groups": [], "updatedAt": 1700000000000,
         "schemaVersion": 4, "appVersionCode": 5000000, "appVersionName": "5.0.0", "appOrigin": "android"}
        """
    }
}

/// Test vault passphrase (>= 8 characters).
let PW = "vault passphrase 1"

extension VaultModel {
    /// Shorthands for the old setup calls.
    func setupSystem() async throws {
        try await setup(vaultPassphrase: PW, choice: UnlockChoice(useKeychain: true, gate: .system))
    }
    func setupNoPrompt() async throws {
        try await setup(vaultPassphrase: PW, choice: UnlockChoice(useKeychain: true, gate: .none))
    }
    func setupPassphraseOnly(_ p: String = PW) async throws {
        try await setup(vaultPassphrase: p, choice: UnlockChoice(useKeychain: false, gate: .system))
    }
    func setupAppPassword(_ ap: String = "1234") async throws {
        try await setup(vaultPassphrase: PW, choice: UnlockChoice(useKeychain: true, gate: .appPassword), appPassword: ap)
    }
}

/// A fixture vault from crates/vault-core/tests/fixtures copied into `dir`, its dev key put into `sec`.
func installFixture(_ name: String, into dir: TempDir, security sec: MemorySecurity) throws {
    let fixtures = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../../../crates/vault-core/tests/fixtures").standardizedFileURL
    try FileManager.default.createDirectory(at: dir.url, withIntermediateDirectories: true)
    try FileManager.default.copyItem(at: fixtures.appendingPathComponent(name),
                                     to: dir.url.appendingPathComponent("vault.d2fa"))
    let text = try String(contentsOf: fixtures.appendingPathComponent("\(name).devkey"), encoding: .utf8)
    let line = text.split(separator: "\n").first { !$0.hasPrefix("#") }!
    let parts = line.split(separator: " ").map(String.init)
    var bytes = Data()
    var i = parts[1].startIndex
    while i < parts[1].endIndex {
        let j = parts[1].index(i, offsetBy: 2)
        bytes.append(UInt8(parts[1][i..<j], radix: 16)!)
        i = j
    }
    sec.putKey(parts[0], bytes)
}
