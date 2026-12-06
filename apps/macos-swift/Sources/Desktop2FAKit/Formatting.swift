import Foundation
import VaultFFI

public enum CodeFormat {
    /// "123456" -> "123 456", "12345678" -> "1234 5678", "1234567" -> "123 4567".
    /// Non-numeric (Steam) codes are returned unchanged.
    public static func grouped(_ code: String) -> String {
        guard code.count >= 6, code.allSatisfy(\.isNumber) else { return code }
        let split = code.count / 2
        let i = code.index(code.startIndex, offsetBy: split)
        return "\(code[..<i]) \(code[i...])"
    }

    /// Spoken form for VoiceOver ("1 2 3, 4 5 6").
    public static func spoken(_ code: String) -> String {
        grouped(code).split(separator: " ").map { $0.map(String.init).joined(separator: " ") }.joined(separator: ", ")
    }

    public static func title(_ a: AccountSummary) -> String {
        a.issuer.isEmpty ? (a.label.isEmpty ? "Untitled" : a.label) : a.issuer
    }

    public static func subtitle(_ a: AccountSummary) -> String? {
        a.issuer.isEmpty || a.label.isEmpty ? nil : a.label
    }
}

public enum AccountFilter {
    /// Case-insensitive match on issuer, label and tags; all whitespace-separated terms must match.
    public static func matches(_ a: AccountSummary, query: String) -> Bool {
        let terms = query.lowercased().split(whereSeparator: \.isWhitespace)
        if terms.isEmpty { return true }
        let hay = ([a.issuer, a.label] + a.tags).joined(separator: " ").lowercased()
        return terms.allSatisfy { hay.contains($0) }
    }

    /// Stable: pinned first, otherwise keep the engine's order.
    public static func filter(_ codes: [AccountCodeView], query: String) -> [AccountCodeView] {
        let hits = codes.filter { matches($0.account, query: query) }
        return hits.filter(\.account.pinned) + hits.filter { !$0.account.pinned }
    }
}
