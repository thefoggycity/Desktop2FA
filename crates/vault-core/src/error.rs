use thiserror::Error;

/// Errors produced by `vault-core`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("vault is locked")]
    Locked,
    #[error("vault already initialized")]
    AlreadyInitialized,
    #[error("vault not initialized")]
    NotInitialized,
    #[error("account not found")]
    NotFound,
    /// AEAD authentication failed: file tampered/corrupted, or wrong key/passphrase.
    #[error("vault corrupted or wrong key")]
    CorruptedOrWrongKey,
    #[error("unsupported or malformed file format: {0}")]
    Format(String),
    #[error("invalid otpauth URI: {0}")]
    InvalidUri(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("no QR code found")]
    QrNotFound,
    #[error("duplicate account: {issuer} / {label}")]
    DuplicateAccount { issuer: String, label: String },
    #[error("unsupported or invalid import file: {0}")]
    ImportUnsupported(String),
    #[error("import file is password protected; password required")]
    ImportPasswordRequired,
    #[error("wrong password for import file")]
    ImportWrongPassword,
    /// The vault has no passphrase slot (a vault made before the passphrase was mandatory).
    #[error("no vault passphrase configured")]
    NoRecovery,
    /// Passphrase slot unwrap failed (wrong passphrase).
    #[error("wrong passphrase")]
    WrongPassphrase,
    /// The mode (passphrase-only, app password) or operation needs a passphrase slot.
    #[error("a vault passphrase is required")]
    PassphraseSlotRequired,
    /// App password check failed.
    #[error("wrong app password")]
    WrongAppPassword,
    /// The vault is in app-password mode; the app password is required.
    #[error("vault is in app-password mode; app password required")]
    AppPasswordRequired,
    /// The operation needs the passphrase because the vault is in passphrase-only mode.
    #[error("vault is in passphrase-only mode; passphrase required")]
    PassphraseRequired,
    #[error("vault file was modified externally (expected revision {expected}, found {found})")]
    Conflict { expected: u64, found: u64 },
    #[error("I/O error: {0}")]
    Io(String),
    #[error("crypto error: {0}")]
    Crypto(String),
}

impl From<std::io::Error> for CoreError {
    fn from(e: std::io::Error) -> Self {
        CoreError::Io(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, CoreError>;
