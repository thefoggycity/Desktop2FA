//! `PlatformSecurity`: implemented by each native shell (Keychain + LAContext
//! on macOS, Windows Hello / Credential Manager, libsecret / polkit on Linux).

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BiometricKind {
    None,
    TouchId,
    WindowsHello,
    PolkitFingerprint,
    SystemPassword,
}

/// Who can read the vault key once it is in the OS keystore. Reported by
/// each shell so the UI can warn honestly next to "Use system keychain".
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KeystoreIsolation {
    /// Only this app can read the key silently; other programs running as the
    /// user get an OS dialog (macOS login keychain: the item's ACL is tied to
    /// the exact app build). They can still delete it.
    PerApp,
    /// Any process running as the logged-in user can read the key without a
    /// prompt (Linux Secret Service, plain Windows Credential Manager/DPAPI).
    /// The UI warns that this is weaker against malware running as the user.
    UserSession,
    /// The OS releases the key only after user authentication (the goal for
    /// Windows Hello-protected keys). Not offered by any shell yet.
    AuthGated,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SecurityError {
    #[error("Authentication cancelled by user")]
    Cancelled,
    #[error("Authentication failed")]
    AuthFailed,
    #[error("Key not found in OS keystore")]
    NotFound,
    #[error("OS keystore unavailable: {detail}")]
    Unavailable { detail: String },
    #[error("Clipboard operation failed: {detail}")]
    ClipboardFailed { detail: String },
}

/// Required by UniFFI for errors returned from foreign callbacks: a foreign
/// implementation that throws something unexpected maps to `Unavailable`.
impl From<uniffi::UnexpectedUniFFICallbackError> for SecurityError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        SecurityError::Unavailable { detail: format!("unexpected callback error: {}", e.reason) }
    }
}

/// Implemented by the native shell. Implementations may block (e.g. while a
/// Touch ID prompt is shown); the engine never holds its session lock across
/// these calls and never expects them to call back into the engine.
#[uniffi::export(callback_interface)]
pub trait PlatformSecurity: Send + Sync {
    /// Store the 32-byte VMK for `vault_id` (hex UUID string), optionally
    /// protected by biometric / user presence.
    fn store_master_key(&self, vault_id: String, key: Vec<u8>, require_biometric: bool) -> Result<(), SecurityError>;
    /// Load the VMK. If `authenticate_user` is true the implementation must
    /// first verify user presence (Touch ID / Windows Hello / polkit / login
    /// password), showing `prompt_reason`, and fail with `Cancelled` /
    /// `AuthFailed` if that does not succeed. If false (the vault is in
    /// `UnlockMode::KeystoreNoPrompt`, recorded in the authenticated vault
    /// header) it must read the key without any in-app prompt; OS-level
    /// keystore dialogs (e.g. macOS asking to allow a rebuilt app) may still
    /// appear. The engine alone decides this flag.
    fn load_master_key(
        &self,
        vault_id: String,
        prompt_reason: String,
        authenticate_user: bool,
    ) -> Result<Vec<u8>, SecurityError>;
    fn delete_master_key(&self, vault_id: String) -> Result<(), SecurityError>;
    /// The system authentication available for the "ask before opening"
    /// option: `TouchId` / `SystemPassword` on macOS, `WindowsHello` on
    /// Windows, `PolkitFingerprint` / `SystemPassword` on Linux. `None` means
    /// no usable system authentication: the shell greys that option out.
    fn biometric_available(&self) -> BiometricKind;
    /// How well the OS keystore isolates the stored key (see [`KeystoreIsolation`]).
    fn keystore_isolation(&self) -> KeystoreIsolation;
    /// Copy `text` to the clipboard marked concealed/transient and clear it
    /// after `clear_after_secs` (0 = do not clear).
    fn copy_concealed(&self, text: String, clear_after_secs: u32) -> Result<(), SecurityError>;
}
