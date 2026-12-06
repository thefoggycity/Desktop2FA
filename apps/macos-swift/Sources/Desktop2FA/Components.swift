import Desktop2FAKit
import SwiftUI
import VaultFFI

/// Countdown ring driven by wall-clock time so it stays in sync with the TOTP window.
struct CountdownRing: View {
    let period: UInt32
    var size: CGFloat = 20

    var body: some View {
        TimelineView(.animation(minimumInterval: 0.1, paused: false)) { ctx in
            let p = Double(max(period, 1))
            let t = Self.now(ctx.date).timeIntervalSince1970
            let remaining = p - t.truncatingRemainder(dividingBy: p)
            let frac = remaining / p
            ZStack {
                Circle().stroke(.quaternary, lineWidth: 2.5)
                Circle()
                    .trim(from: 0, to: frac)
                    .stroke(remaining <= 5 ? Color.orange : Color.accentColor,
                            style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                Text("\(Int(remaining.rounded(.up)))")
                    .font(.system(size: size * 0.42, weight: .medium).monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            .frame(width: size, height: size)
            .accessibilityElement()
            .accessibilityLabel("\(Int(remaining.rounded(.up))) seconds remaining")
        }
    }
}

extension CountdownRing {
    /// Wall-clock time, or the debug harness's pinned time (D2FA_DEBUG_NOW).
    static func now(_ date: Date) -> Date {
        #if DEBUG
        return DebugSnapshot.pinnedNow ?? date
        #else
        return date
        #endif
    }
}

/// Coloured initial for an account.
struct AccountAvatar: View {
    let account: AccountSummary
    var size: CGFloat = 28

    var body: some View {
        let title = CodeFormat.title(account)
        let initial = title.first.map { String($0).uppercased() } ?? "?"
        let hue = Double(abs(title.lowercased().hashValueStable) % 360) / 360
        Circle()
            .fill(Color(hue: hue, saturation: 0.45, brightness: 0.75).gradient)
            .overlay(Text(initial).font(.system(size: size * 0.48, weight: .semibold)).foregroundStyle(.white))
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

extension String {
    /// Deterministic across launches (unlike `hashValue`).
    var hashValueStable: Int {
        var h: UInt32 = 2166136261
        for b in utf8 { h = (h ^ UInt32(b)) &* 16777619 }
        return Int(h & 0x7fffffff)
    }
}

/// One account with its current code, used by both the menu bar panel and the window.
struct CodeRow: View {
    @Environment(VaultModel.self) private var model
    let item: AccountCodeView
    var compact = false
    var onCopy: () -> Void

    private var account: AccountSummary { item.account }
    private var copied: Bool { model.copiedId == account.id }

    var body: some View {
        // Constant row height: everything that comes and goes (next code, "Copied")
        // sits on the code's line or over the code, never under it.
        HStack(spacing: 10) {
            AccountAvatar(account: account, size: compact ? 24 : 30)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 4) {
                    if account.pinned {
                        Image(systemName: "pin.fill").font(.caption2).foregroundStyle(.secondary)
                            .accessibilityLabel("Pinned")
                    }
                    Text(CodeFormat.title(account)).font(compact ? .callout.weight(.medium) : .body.weight(.medium))
                        .lineLimit(1)
                }
                if let sub = CodeFormat.subtitle(account) {
                    Text(sub).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                if !compact && !account.tags.isEmpty {
                    Text(account.tags.joined(separator: " · ")).font(.caption2).foregroundStyle(.tertiary).lineLimit(1)
                }
            }
            Spacer(minLength: 8)
            // Left of the code, in the flexible space: the issuer/label truncates
            // first and the code and ring never move.
            sideNote
            code
            if account.otpType == .hotp {
                Button(action: onCopy) {
                    Image(systemName: "arrow.clockwise.circle")
                        .font(.system(size: compact ? 18 : 20))
                }
                .buttonStyle(.borderless)
                .help("Copy this code and advance the counter")
                .accessibilityLabel("Copy code and advance counter")
            } else {
                CountdownRing(period: account.period, size: compact ? 20 : 24)
            }
        }
        .padding(.vertical, compact ? 4 : 6)
        .contentShape(Rectangle())
        .animation(.easeOut(duration: 0.15), value: copied)
        .accessibilityElement(children: .combine)
        .accessibilityHint("Copies the code")
        .accessibilityAddTraits(.isButton)
    }

    /// The code, with "Copied" laid over it (same footprint, so nothing shifts).
    private var code: some View {
        Text(CodeFormat.grouped(item.code))
            .font(.system(compact ? .title3 : .title2, design: .monospaced).weight(.semibold))
            .foregroundStyle(account.otpType == .hotp ? .secondary : .primary)
            .lineLimit(1)
            .fixedSize()
            .opacity(copied ? 0 : 1)
            .accessibilityLabel(copied ? "Copied" : CodeFormat.spoken(item.code))
            .overlay(alignment: .trailing) {
                if copied {
                    Label("Copied", systemImage: "checkmark.circle.fill")
                        .font(compact ? .callout.weight(.semibold) : .body.weight(.semibold))
                        .foregroundStyle(.green)
                        .lineLimit(1)
                        .fixedSize()
                        .transition(.opacity)
                        .accessibilityHidden(true)
                }
            }
    }

    /// Small grey note left of the code: the next TOTP code in the last seconds
    /// of its window (main window only), or an HOTP counter.
    @ViewBuilder
    private var sideNote: some View {
        if account.otpType == .hotp {
            Text("counter \(account.counter)")
                .font(.caption2).foregroundStyle(.secondary)
                .lineLimit(1).fixedSize().layoutPriority(1)
        } else if !compact, let next = item.nextCode {
            Text("next \(CodeFormat.grouped(next))")
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(1).fixedSize().layoutPriority(1)
                .transaction { $0.animation = nil }
                .accessibilityLabel("Next code \(CodeFormat.spoken(next))")
        }
    }
}

/// New secret + confirmation with minimal rules (vault passphrase: 8
/// characters, app password: 4; the engine enforces the same minimums).
struct NewPassphraseFields: View {
    @Binding var passphrase: String
    @Binding var confirm: String
    var label = "Vault passphrase"
    var minLength = NewPassphraseFields.minLength

    static var minLength: Int { Int(vaultPassphraseMinLen()) }
    static var appPasswordMinLength: Int { Int(appPasswordMinLen()) }

    static func problem(_ p: String, _ c: String, minLength: Int = minLength, noun: String = "passphrases") -> String? {
        if p.isEmpty { return nil }
        if p.count < minLength { return "Use at least \(minLength) characters." }
        if !c.isEmpty && p != c { return "The \(noun) don't match." }
        return nil
    }

    static func isValid(_ p: String, _ c: String, minLength: Int = minLength) -> Bool {
        p.count >= minLength && p == c
    }

    var body: some View {
        SecureField(label, text: $passphrase)
            .textContentType(.newPassword)
        SecureField("Confirm \(label.lowercased())", text: $confirm)
            .textContentType(.newPassword)
        if let p = Self.problem(passphrase, confirm, minLength: minLength,
                                noun: label.lowercased().contains("password") ? "passwords" : "passphrases") {
            Text(p).font(.caption).foregroundStyle(.red)
        }
    }
}

/// The standard round "?" help button; opens "How unlocking works".
struct UnlockHelpButton: View {
    @State private var shown = false

    var body: some View {
        HelpLink { shown.toggle() }
            .controlSize(.small)
            .help(PlatformText.helpTitle)
            .accessibilityLabel(PlatformText.helpTitle)
            .popover(isPresented: $shown, arrowEdge: .trailing) { UnlockHelpPopover() }
            #if DEBUG
            .onAppear {
                if DebugSnapshot.showHelp || DebugControl.shared.showHelp {
                    Task { try? await Task.sleep(for: .seconds(0.6)); shown = true }
                }
            }
            .onChange(of: DebugControl.shared.showHelp) { _, v in shown = v }
            #endif
    }
}

struct UnlockHelpPopover: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            Text(PlatformText.helpTitle).font(.headline)
            ForEach(PlatformText.helpParagraphs, id: \.0) { heading, body in
                VStack(alignment: .leading, spacing: 2) {
                    Text(heading).font(.callout.weight(.semibold))
                    Text(body).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(14)
        .frame(width: 340, alignment: .leading)
    }
}

/// "When opening the app": three mutually exclusive choices (native radio
/// group). The system-authentication choice is greyed when the Mac has none.
struct OpenGatePicker: View {
    @Binding var selection: OpenGate
    let kind: BiometricKind
    var labelsHidden = true

    @Environment(\.isEnabled) private var isEnabled

    private func unavailable(_ gate: OpenGate) -> Bool {
        !isEnabled || (gate == .system && !PlatformText.systemAuthAvailable(kind))
    }

    var body: some View {
        // A radio-group item ignores `.disabled`, so an unavailable choice is
        // drawn greyed and selecting it is ignored.
        let guarded = Binding(get: { selection }, set: { if isEnabled && !unavailable($0) { selection = $0 } })
        Picker(PlatformText.gateGroupTitle, selection: guarded) {
            ForEach([OpenGate.none, .system, .appPassword], id: \.self) { gate in
                VStack(alignment: .leading, spacing: 1) {
                    Text(PlatformText.gateTitle(gate, kind))
                        .foregroundStyle(unavailable(gate) ? .tertiary : .primary)
                    Text(PlatformText.gateCaption(gate, kind))
                        .font(.caption).foregroundStyle(unavailable(gate) ? .tertiary : .secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.vertical, 1)
                .tag(gate)
                .disabled(gate == .system && !PlatformText.systemAuthAvailable(kind))
                .help(PlatformText.gateHelp(gate, kind))
            }
        }
        .pickerStyle(.radioGroup)
        .modifier(HideLabels(hidden: labelsHidden))
    }
}

private struct HideLabels: ViewModifier {
    let hidden: Bool
    func body(content: Content) -> some View {
        if hidden { content.labelsHidden() } else { content }
    }
}

/// Orange note beside the keychain switch when other programs running as the
/// user can read the key (`KeystoreIsolation.userSession`; never on macOS today).
struct KeystoreWarning: View {
    var body: some View {
        Label(PlatformText.userSessionKeystoreWarning, systemImage: "exclamationmark.triangle.fill")
            .font(.caption)
            .foregroundStyle(.orange)
            .fixedSize(horizontal: false, vertical: true)
    }
}

struct BusyLabel: View {
    let text: String
    var body: some View {
        HStack(spacing: 6) {
            ProgressView().controlSize(.small)
            Text(text).font(.callout).foregroundStyle(.secondary)
        }
    }
}

extension BiometricKind {
    var unlockTitle: String {
        switch self {
        case .touchId: "Unlock with Touch ID"
        default: "Unlock"
        }
    }

    var symbol: String {
        switch self {
        case .touchId: "touchid"
        default: "lock.open"
        }
    }
}
