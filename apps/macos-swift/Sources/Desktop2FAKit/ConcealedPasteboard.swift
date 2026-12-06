import AppKit
import VaultFFI

/// Writes codes to a pasteboard marked as concealed + transient
/// (http://nspasteboard.org: clipboard managers should not record or display
/// them) and clears them after a delay, but only if nobody has written to the
/// pasteboard since (the `changeCount` still matches what we wrote).
public final class ConcealedPasteboard: @unchecked Sendable {
    // @unchecked: `pasteboardName` is immutable; all NSPasteboard access is on the main thread.
    public static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    public static let transientType = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")

    let pasteboardName: NSPasteboard.Name

    /// `name` = `.general` for the system clipboard; tests use a private named pasteboard.
    public init(name: NSPasteboard.Name = .general) {
        self.pasteboardName = name
    }

    /// Copy `text`; if `clearAfter` > 0, clear it later if still ours.
    /// Callable from any thread (hops to the main thread for AppKit).
    public func copy(_ text: String, clearAfter: TimeInterval) throws {
        let ok: Bool = Self.onMain {
            let pb = NSPasteboard(name: self.pasteboardName)
            pb.clearContents()
            pb.declareTypes([.string, Self.concealedType, Self.transientType], owner: nil)
            let wrote = pb.setString(text, forType: .string)
                && pb.setData(Data(), forType: Self.concealedType)
                && pb.setData(Data(), forType: Self.transientType)
            guard wrote else { return false }
            let written = pb.changeCount
            if clearAfter > 0 {
                let name = self.pasteboardName
                DispatchQueue.main.asyncAfter(deadline: .now() + clearAfter) {
                    Self.clearIfUnchanged(name: name, expectedChangeCount: written)
                }
            }
            return true
        }
        if !ok { throw SecurityError.ClipboardFailed(detail: "could not write to the pasteboard") }
    }

    /// Clears the pasteboard only if `changeCount` still equals what we wrote.
    @discardableResult
    static func clearIfUnchanged(name: NSPasteboard.Name, expectedChangeCount: Int) -> Bool {
        let pb = NSPasteboard(name: name)
        guard pb.changeCount == expectedChangeCount else { return false }
        pb.clearContents()
        return true
    }

    static func onMain<T: Sendable>(_ body: @MainActor () -> T) -> T {
        if Thread.isMainThread {
            return MainActor.assumeIsolated(body)
        }
        return DispatchQueue.main.sync { MainActor.assumeIsolated(body) }
    }
}
