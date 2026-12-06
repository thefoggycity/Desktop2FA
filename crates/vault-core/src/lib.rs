//! Desktop 2FA vault core.
//!
//! Pure Rust, no UI / FFI / OS-keystore dependencies. The 32-byte Vault Master
//! Key (VMK) is always supplied by the caller (the FFI layer obtains it from the
//! OS credential store through `PlatformSecurity`).

pub mod app_password;
pub mod crypto;
pub mod error;
pub mod format;
pub mod import;
pub mod model;
pub mod otp;
pub mod qr;
pub mod storage;
pub mod uri;
pub mod vault;

pub use app_password::AppPasswordHash;
pub use error::CoreError;
pub use format::UnlockMode;
pub use model::{
    AccountMeta, AccountRecord, HashAlgorithm, ImportedAccount, OtpParams, OtpType, VaultPayload, VaultSettings,
};
pub use vault::{CodeEntry, ImportCandidate, VaultSession, VaultState};

/// Current UNIX time in seconds (used for record timestamps only; OTP
/// generation always takes `now` explicitly).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
