import Foundation
import Security

/// Test-only: describe a generic-password item's legacy (file keychain) ACL.
enum KeychainACLDump {
    struct Entry {
        var auths: [String]
        /// nil = any application; [] = none (always prompts).
        var apps: [String]?
        var description: String
    }

    struct Result {
        var entries: [Entry]
        var partitions: [String]
        var lines: [String] {
            entries.map { e in
                let apps = e.apps.map { $0.isEmpty ? "<none: always confirm>" : $0.joined(separator: ", ") }
                    ?? "<any application>"
                let auths = e.auths.map { $0.replacingOccurrences(of: "ACLAuthorization", with: "") }
                return "\(auths.joined(separator: ",")) -> \(apps)"
            } + ["partitions: \(partitions)"]
        }
    }

    static func describe(service: String, account: String) throws -> Result {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service, kSecAttrAccount as String: account,
                                kSecReturnRef as String: true]
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        guard st == errSecSuccess, let ref = out else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(st)) }
        var access: SecAccess?
        let ast = SecKeychainItemCopyAccess(ref as! SecKeychainItem, &access)
        guard ast == errSecSuccess, let access else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(ast)) }
        var list: CFArray?
        SecAccessCopyACLList(access, &list)
        var entries: [Entry] = []
        var partitions: [String] = []
        for acl in (list as? [SecACL]) ?? [] {
            var apps: CFArray?
            var desc: CFString?
            var sel = SecKeychainPromptSelector()
            SecACLCopyContents(acl, &apps, &desc, &sel)
            let auths = (SecACLCopyAuthorizations(acl) as? [String]) ?? []
            var names: [String]?
            if let apps = apps as? [SecTrustedApplication] {
                names = apps.map { app in
                    var d: CFData?
                    SecTrustedApplicationCopyData(app, &d)
                    let s = d.flatMap { String(data: $0 as Data, encoding: .utf8) } ?? "?"
                    return s.trimmingCharacters(in: CharacterSet(charactersIn: "\0"))
                }
            }
            let description = (desc as String?) ?? ""
            if auths.contains("ACLAuthorizationPartitionID"), let data = hexData(description),
               let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
                partitions = (plist["Partitions"] as? [String]) ?? []
            }
            entries.append(Entry(auths: auths, apps: names, description: description))
        }
        return Result(entries: entries, partitions: partitions)
    }

    private static func hexData(_ s: String) -> Data? {
        guard s.count % 2 == 0 else { return nil }
        var d = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            guard let b = UInt8(s[i..<j], radix: 16) else { return nil }
            d.append(b)
            i = j
        }
        return d
    }
}
