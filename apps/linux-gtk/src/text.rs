//! Platform wording, the unlock choice, the app-password throttle, code
//! formatting and user-facing error text. No GTK here: unit tested.

use std::time::{Duration, Instant};

use vault_ffi::{AccountSummary, BiometricKind, SecurityError, UnlockMode, VaultError};

/// "When opening the app" (only with the system keyring).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenGate {
    /// Don't ask: opens for anyone using the account (`KeystoreNoPrompt`).
    None,
    /// System authentication: polkit (login password / fingerprint) (`Keystore`).
    System,
    /// A separate app password checked by the engine (`KeystoreAppPassword`).
    AppPassword,
}

/// The user's two switches mapped onto the engine's `UnlockMode`. The vault
/// passphrase is always there and is not part of the choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlockChoice {
    pub use_keyring: bool,
    /// Remembered (and shown greyed out) while the keyring is off.
    pub gate: OpenGate,
}

impl UnlockChoice {
    pub fn from_mode(mode: UnlockMode, fallback_gate: OpenGate) -> Self {
        match mode {
            UnlockMode::PassphraseOnly => Self { use_keyring: false, gate: fallback_gate },
            UnlockMode::Keystore => Self { use_keyring: true, gate: OpenGate::System },
            UnlockMode::KeystoreNoPrompt => Self { use_keyring: true, gate: OpenGate::None },
            UnlockMode::KeystoreAppPassword => Self { use_keyring: true, gate: OpenGate::AppPassword },
        }
    }

    pub fn mode(self) -> UnlockMode {
        if !self.use_keyring {
            return UnlockMode::PassphraseOnly;
        }
        match self.gate {
            OpenGate::None => UnlockMode::KeystoreNoPrompt,
            OpenGate::System => UnlockMode::Keystore,
            OpenGate::AppPassword => UnlockMode::KeystoreAppPassword,
        }
    }

    /// First-run default: keyring on, system authentication; without usable
    /// system authentication the app password (never silently "don't ask").
    pub fn default_for(system_auth: BiometricKind) -> Self {
        let gate = if system_auth_available(system_auth) { OpenGate::System } else { OpenGate::AppPassword };
        Self { use_keyring: true, gate }
    }
}

pub fn system_auth_available(kind: BiometricKind) -> bool {
    kind != BiometricKind::None
}

// ----- wording (Linux) -------------------------------------------------------

pub const KEYRING_SWITCH: &str = "Use system keyring";
pub const KEYRING_LONG: &str = "your login keyring (GNOME Keyring)";
pub const COMPUTER: &str = "computer";
pub const GATE_GROUP_TITLE: &str = "When opening the app";

pub fn system_auth_name(kind: BiometricKind) -> &'static str {
    match kind {
        BiometricKind::PolkitFingerprint => "Fingerprint or login password",
        BiometricKind::TouchId => "Touch ID or login password",
        BiometricKind::WindowsHello => "Windows Hello",
        BiometricKind::SystemPassword | BiometricKind::None => "Login password",
    }
}

pub fn gate_title(gate: OpenGate, kind: BiometricKind) -> &'static str {
    match gate {
        OpenGate::None => "Don't ask",
        OpenGate::System => system_auth_name(kind),
        OpenGate::AppPassword => "App password",
    }
}

pub fn gate_caption(gate: OpenGate, kind: BiometricKind) -> String {
    match gate {
        OpenGate::None => "Opens for anyone using your account.".into(),
        OpenGate::System if system_auth_available(kind) => match kind {
            BiometricKind::PolkitFingerprint => "Asks for your fingerprint or login password each time.".into(),
            _ => "Asks for your login password each time.".into(),
        },
        OpenGate::System => {
            "Not available: the Desktop 2FA polkit policy is not installed (install the .deb package).".into()
        }
        OpenGate::AppPassword => "A separate password for this app.".into(),
    }
}

pub fn vault_passphrase_help() -> String {
    format!("Encrypts your vault and always opens it, on any {COMPUTER}. It is never stored and can't be recovered.")
}

pub fn keyring_help() -> String {
    format!("Keep the vault key in {KEYRING_LONG} so you don't type the passphrase each time.")
}

/// Next to the keyring switch: on Linux any program running as the user can
/// ask the Secret Service for the key while the login keyring is unlocked.
pub const USER_SESSION_KEYSTORE_WARNING: &str =
    "Any program running under your account can read the key from the keyring. Less secure against malware.";

pub const HELP_TITLE: &str = "How unlocking works";

pub fn help_paragraphs() -> Vec<(&'static str, String)> {
    vec![
        (
            "Vault passphrase",
            format!(
                "Always required. It encrypts your vault and can always open it, on this or any {COMPUTER}. \
                 It is never stored; if you forget it, it can't be recovered."
            ),
        ),
        (
            "System keyring (optional)",
            format!(
                "Keeps the vault key in {KEYRING_LONG} so you don't type the passphrase each time. While you are \
                 logged in, the keyring is unlocked and any program running as you can read the key. Off: nothing \
                 is stored, and you type the passphrase every time."
            ),
        ),
        (
            "When opening the app (with keyring only)",
            format!(
                "Ask for your login password (or fingerprint) through polkit, or for a separate app password. \
                 This is a lock on the app, not extra encryption: it stops someone else at your unlocked \
                 {COMPUTER}. \u{201C}Don't ask\u{201D} opens it for anyone using your account."
            ),
        ),
    ]
}

// ----- throttle ----------------------------------------------------------------

/// Growing delay after wrong app passwords (in memory only; reset on success or
/// restart). Two free attempts, then 2, 4, 8, ... seconds, at most 60.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttemptThrottle {
    failures: u32,
    not_before: Option<Instant>,
}

impl AttemptThrottle {
    pub fn delay_after(failures: u32) -> Duration {
        if failures < 3 {
            Duration::ZERO
        } else {
            Duration::from_secs((1u64 << (failures - 2).min(6)).min(60))
        }
    }

    pub fn record_failure(&mut self, now: Instant) {
        self.failures += 1;
        let d = Self::delay_after(self.failures);
        self.not_before = (!d.is_zero()).then(|| now + d);
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Time left before the next attempt (zero = allowed now).
    pub fn remaining(&self, now: Instant) -> Duration {
        self.not_before.map(|t| t.saturating_duration_since(now)).unwrap_or_default()
    }

    pub fn check(&self, now: Instant) -> Result<(), String> {
        let wait = self.remaining(now);
        if wait.is_zero() {
            Ok(())
        } else {
            let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            Err(format!("Too many wrong attempts. Try again in {secs} seconds."))
        }
    }
}

// ----- formatting ---------------------------------------------------------------

/// "123456" -> "123 456", "12345678" -> "1234 5678", "1234567" -> "123 4567".
/// Non-numeric (Steam) codes are returned unchanged.
pub fn grouped_code(code: &str) -> String {
    let n = code.chars().count();
    if n < 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return code.to_string();
    }
    let (a, b) = code.split_at(n / 2);
    format!("{a} {b}")
}

pub fn account_title(a: &AccountSummary) -> String {
    match (a.issuer.trim().is_empty(), a.label.trim().is_empty()) {
        (false, _) => a.issuer.clone(),
        (true, false) => a.label.clone(),
        (true, true) => "Untitled".into(),
    }
}

pub fn account_subtitle(a: &AccountSummary) -> Option<String> {
    (!a.issuer.trim().is_empty() && !a.label.trim().is_empty()).then(|| a.label.clone())
}

/// (label, seconds) choices for "Lock after inactivity". 0 = never.
pub const AUTO_LOCK_CHOICES: &[(&str, u32)] = &[
    ("Never", 0),
    ("1 minute", 60),
    ("2 minutes", 120),
    ("5 minutes", 300),
    ("10 minutes", 600),
    ("15 minutes", 900),
    ("30 minutes", 1800),
    ("1 hour", 3600),
];

/// (label, seconds) choices for "Clear copied codes". 0 = never.
pub const CLIPBOARD_CHOICES: &[(&str, u32)] = &[
    ("Never", 0),
    ("10 seconds", 10),
    ("20 seconds", 20),
    ("30 seconds", 30),
    ("45 seconds", 45),
    ("1 minute", 60),
    ("90 seconds", 90),
    ("2 minutes", 120),
];

/// Index of the choice closest to `value` (keeps odd values from other builds selectable).
pub fn choice_index(choices: &[(&str, u32)], value: u32) -> usize {
    choices.iter().enumerate().min_by_key(|(_, (_, v))| v.abs_diff(value)).map(|(i, _)| i).unwrap_or(0)
}

// ----- errors -------------------------------------------------------------------

/// User-facing text for an engine error. `None` = say nothing (user cancelled).
pub fn vault_error(e: &VaultError) -> Option<String> {
    Some(match e {
        VaultError::Locked => "The vault is locked.".into(),
        VaultError::AlreadyInitialized => "A vault already exists.".into(),
        VaultError::NotFound => "That account no longer exists.".into(),
        VaultError::CorruptedOrWrongKey => {
            "The vault could not be decrypted. The file may be damaged or the key is wrong.".into()
        }
        VaultError::InvalidUri { reason } => format!("That is not a valid otpauth link ({reason})."),
        VaultError::QrNotFound => "No QR code was found in the image.".into(),
        VaultError::DuplicateAccount { issuer, label } => {
            let name = [issuer.as_str(), label.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>();
            if name.is_empty() {
                "This account is already in your vault.".into()
            } else {
                format!("This account is already in your vault: {}.", name.join(" – "))
            }
        }
        VaultError::Security { source } => return security_error(source),
        VaultError::Io { detail } => format!("Could not read or write the vault file ({detail})."),
        VaultError::NotInitialized => "No vault has been set up yet.".into(),
        VaultError::InvalidInput { reason } => format!("Invalid input: {reason}."),
        VaultError::UnsupportedFormat { .. } => "The vault file has an unsupported or damaged format.".into(),
        VaultError::Conflict { .. } => {
            "The vault file was changed by another process. Lock and unlock to reload it.".into()
        }
        VaultError::UnsupportedImportFile { reason } => format!("This file can't be imported: {reason}."),
        VaultError::ImportPasswordRequired => "This backup is password protected.".into(),
        VaultError::ImportWrongPassword => "Wrong password for this backup.".into(),
        VaultError::VaultPassphraseNotSet => "This vault has no vault passphrase yet. Set one first.".into(),
        VaultError::WrongPassphrase => "Wrong vault passphrase.".into(),
        VaultError::PassphraseRequired => "Enter your vault passphrase.".into(),
        VaultError::AppPasswordRequired => "Enter your app password.".into(),
        VaultError::WrongAppPassword => "Wrong app password.".into(),
    })
}

pub fn security_error(e: &SecurityError) -> Option<String> {
    Some(match e {
        SecurityError::Cancelled => return None,
        SecurityError::AuthFailed => "Authentication failed.".into(),
        SecurityError::NotFound => {
            "The vault key is missing from your keyring. Unlock with your vault passphrase to restore it.".into()
        }
        SecurityError::Unavailable { detail } => format!("The keyring or polkit is unavailable: {detail}"),
        SecurityError::ClipboardFailed { .. } => "Could not copy to the clipboard.".into(),
    })
}

#[cfg(test)]
fn is_cancellation(e: &VaultError) -> bool {
    matches!(e, VaultError::Security { source: SecurityError::Cancelled })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choice_round_trips_modes() {
        for mode in [
            UnlockMode::PassphraseOnly,
            UnlockMode::Keystore,
            UnlockMode::KeystoreNoPrompt,
            UnlockMode::KeystoreAppPassword,
        ] {
            assert_eq!(UnlockChoice::from_mode(mode, OpenGate::System).mode(), mode);
        }
        let off = UnlockChoice { use_keyring: false, gate: OpenGate::None };
        assert_eq!(off.mode(), UnlockMode::PassphraseOnly);
    }

    #[test]
    fn default_choice_never_dont_ask() {
        assert_eq!(UnlockChoice::default_for(BiometricKind::SystemPassword).gate, OpenGate::System);
        assert_eq!(UnlockChoice::default_for(BiometricKind::PolkitFingerprint).gate, OpenGate::System);
        assert_eq!(UnlockChoice::default_for(BiometricKind::None).gate, OpenGate::AppPassword);
        assert!(UnlockChoice::default_for(BiometricKind::None).use_keyring);
    }

    #[test]
    fn throttle_delays() {
        let d: Vec<u64> = (1..=10).map(|n| AttemptThrottle::delay_after(n).as_secs()).collect();
        assert_eq!(d, vec![0, 0, 2, 4, 8, 16, 32, 60, 60, 60]);
        let t0 = Instant::now();
        let mut t = AttemptThrottle::default();
        t.record_failure(t0);
        t.record_failure(t0);
        assert!(t.check(t0).is_ok());
        t.record_failure(t0);
        assert_eq!(t.remaining(t0), Duration::from_secs(2));
        assert!(t.check(t0).unwrap_err().contains("2 seconds"));
        assert!(t.check(t0 + Duration::from_secs(2)).is_ok());
        t.reset();
        assert!(t.check(t0).is_ok());
    }

    #[test]
    fn grouping() {
        assert_eq!(grouped_code("123456"), "123 456");
        assert_eq!(grouped_code("12345678"), "1234 5678");
        assert_eq!(grouped_code("1234567"), "123 4567");
        assert_eq!(grouped_code("12345"), "12345");
        assert_eq!(grouped_code("K7RX2"), "K7RX2");
    }

    #[test]
    fn titles() {
        let mut a = AccountSummary {
            id: String::new(),
            issuer: "GitHub".into(),
            label: "me@example.com".into(),
            otp_type: vault_ffi::OtpTypeDto::Totp,
            algorithm: vault_ffi::HashAlgorithmDto::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            pinned: false,
            sort_order: 0,
            tags: vec![],
        };
        assert_eq!(account_title(&a), "GitHub");
        assert_eq!(account_subtitle(&a).as_deref(), Some("me@example.com"));
        a.issuer.clear();
        assert_eq!(account_title(&a), "me@example.com");
        assert_eq!(account_subtitle(&a), None);
        a.label.clear();
        assert_eq!(account_title(&a), "Untitled");
    }

    #[test]
    fn choice_index_picks_nearest() {
        assert_eq!(choice_index(AUTO_LOCK_CHOICES, 0), 0);
        assert_eq!(choice_index(AUTO_LOCK_CHOICES, 300), 3);
        assert_eq!(choice_index(AUTO_LOCK_CHOICES, 290), 3);
        assert_eq!(choice_index(CLIPBOARD_CHOICES, 30), 3);
    }

    #[test]
    fn cancellation_is_silent() {
        let e = VaultError::Security { source: SecurityError::Cancelled };
        assert!(is_cancellation(&e));
        assert_eq!(vault_error(&e), None);
        assert!(vault_error(&VaultError::WrongPassphrase).is_some());
    }
}
