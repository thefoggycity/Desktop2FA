//! UniFFI surface of the Desktop 2FA vault (`VaultEngine`).
//!
//! Rules:
//! * Raw OTP secrets never cross the FFI boundary in normal operation; the UI
//!   gets rendered codes, TTLs and metadata. The `export_account_uri*`
//!   functions are the only exception and re-authenticate first according to
//!   the unlock mode (OS prompt, app password or vault passphrase; nothing in
//!   `KeystoreNoPrompt` mode, which by the user's choice has no in-app
//!   authentication at all).
//! * Unlock model: a vault passphrase is mandatory for new vaults (a random
//!   VMK wrapped by Argon2id(passphrase) in the header) and always unlocks.
//!   Optionally the VMK is also kept in the OS keystore, with no gate
//!   (`KeystoreNoPrompt`), the OS prompt (`Keystore`) or an app password
//!   checked by this engine (`KeystoreAppPassword`).
//! * Lock ordering: `PlatformSecurity` callbacks (which may block on a Touch ID
//!   prompt) are never invoked while the session lock is held, so `status()` /
//!   `list_codes()` stay responsive from other threads. Flows that combine a
//!   callback with a state change (initialize / unlock / recovery / reset) are
//!   serialised by a separate `auth_gate` mutex, which `status()`,
//!   `list_codes()` and `lock()` never take.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use vault_core::app_password::APP_PASSWORD_KDF;
use vault_core::crypto::{self, KdfParams};
use vault_core::format::{self, RecoverySlot};
use vault_core::model::{
    self, format_uuid, parse_uuid, AccountMeta, HashAlgorithm, ImportedAccount, OtpParams, OtpType,
};
use vault_core::vault::{self as core_vault, VaultState};
use vault_core::{
    import, otp, qr, uri, AppPasswordHash, CoreError, UnlockMode as CoreUnlockMode, VaultSession, VaultSettings,
};
use zeroize::Zeroizing;

pub mod security;
pub use security::{BiometricKind, KeystoreIsolation, PlatformSecurity, SecurityError};

uniffi::setup_scaffolding!();

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VaultStatus {
    Uninitialized,
    Locked,
    Unlocked,
}

/// How the vault is unlocked. Stored in the authenticated header (FLAGS bit2
/// PASSPHRASE_ONLY, bit3 NO_PROMPT, bit4 APP_PASSWORD), readable while locked.
/// In every mode the vault passphrase also unlocks.
///
/// | user's model                         | mode                  |
/// |--------------------------------------|-----------------------|
/// | keychain off                         | `PassphraseOnly`      |
/// | keychain on, don't ask               | `KeystoreNoPrompt`    |
/// | keychain on, Touch ID / login pw     | `Keystore`            |
/// | keychain on, app password            | `KeystoreAppPassword` |
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UnlockMode {
    /// VMK in the OS keystore; the shell authenticates the user (Touch ID,
    /// login password, ...) before reading it.
    Keystore,
    /// VMK never stored in the OS keystore; unlock only with the passphrase.
    PassphraseOnly,
    /// VMK in the OS keystore, read without any in-app authentication: the
    /// vault opens whenever the OS session is unlocked. Never combined with
    /// "require biometric".
    KeystoreNoPrompt,
    /// VMK in the OS keystore, read without OS authentication; the engine
    /// checks an app password (Argon2id hash inside the encrypted payload)
    /// before unlocking. A gate, not encryption.
    KeystoreAppPassword,
}

impl From<CoreUnlockMode> for UnlockMode {
    fn from(m: CoreUnlockMode) -> Self {
        match m {
            CoreUnlockMode::Keystore => Self::Keystore,
            CoreUnlockMode::PassphraseOnly => Self::PassphraseOnly,
            CoreUnlockMode::KeystoreNoPrompt => Self::KeystoreNoPrompt,
            CoreUnlockMode::KeystoreAppPassword => Self::KeystoreAppPassword,
        }
    }
}

impl From<UnlockMode> for CoreUnlockMode {
    fn from(m: UnlockMode) -> Self {
        match m {
            UnlockMode::Keystore => Self::Keystore,
            UnlockMode::PassphraseOnly => Self::PassphraseOnly,
            UnlockMode::KeystoreNoPrompt => Self::KeystoreNoPrompt,
            UnlockMode::KeystoreAppPassword => Self::KeystoreAppPassword,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OtpTypeDto {
    Totp,
    Hotp,
    Steam,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HashAlgorithmDto {
    Sha1,
    Sha256,
    Sha512,
    Sha224,
    Sha384,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountSummary {
    pub id: String,
    pub issuer: String,
    pub label: String,
    pub otp_type: OtpTypeDto,
    pub algorithm: HashAlgorithmDto,
    pub digits: u8,
    pub period: u32,
    /// HOTP moving factor (0 for TOTP/Steam).
    pub counter: u64,
    pub pinned: bool,
    pub sort_order: i32,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountCodeView {
    pub account: AccountSummary,
    pub code: String,
    /// 0 for HOTP.
    pub remaining_secs: u32,
    /// Next TOTP window's code when <= 5 s are left.
    pub next_code: Option<String>,
}

#[derive(Clone, uniffi::Record)]
pub struct ManualAccountInput {
    pub issuer: String,
    pub label: String,
    pub base32_secret: String,
    pub otp_type: OtpTypeDto,
    pub algorithm: HashAlgorithmDto,
    pub digits: u8,
    pub period: u32,
    pub counter: u64,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct AccountPatch {
    pub issuer: Option<String>,
    pub label: Option<String>,
    pub pinned: Option<bool>,
    pub sort_order: Option<i32>,
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultSettingsDto {
    /// 0 = never.
    pub auto_lock_secs: u32,
    /// 0 = never.
    pub clipboard_clear_secs: u32,
    pub lock_on_sleep: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportCandidate {
    pub index: u32,
    pub issuer: String,
    pub label: String,
    pub otp_type: OtpTypeDto,
    pub algorithm: HashAlgorithmDto,
    pub digits: u8,
    pub period: u32,
    /// Same secret already in the vault (or earlier in this file); skipped on commit.
    pub duplicate: bool,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum VaultError {
    #[error("Vault is locked")]
    Locked,
    #[error("Vault already initialized")]
    AlreadyInitialized,
    #[error("Account not found")]
    NotFound,
    #[error("Vault corrupted or wrong key/passphrase")]
    CorruptedOrWrongKey,
    #[error("Invalid otpauth URI: {reason}")]
    InvalidUri { reason: String },
    #[error("No QR code found")]
    QrNotFound,
    #[error("Account already exists: {issuer} ({label})")]
    DuplicateAccount { issuer: String, label: String },
    #[error("Security error: {source}")]
    Security {
        #[from]
        source: SecurityError,
    },
    #[error("I/O error: {detail}")]
    Io { detail: String },
    // ----- additions beyond the spec -----
    #[error("Vault not initialized")]
    NotInitialized,
    #[error("Invalid input: {reason}")]
    InvalidInput { reason: String },
    #[error("Unsupported or malformed vault file: {detail}")]
    UnsupportedFormat { detail: String },
    #[error("Vault file was modified by another process: {detail}")]
    Conflict { detail: String },
    #[error("Unsupported or invalid import file: {reason}")]
    UnsupportedImportFile { reason: String },
    #[error("Import file is password protected")]
    ImportPasswordRequired,
    #[error("Wrong password for import file")]
    ImportWrongPassword,
    /// The vault has no vault passphrase yet (made before it was
    /// mandatory). Set one with `set_vault_passphrase`; until then unlock
    /// settings cannot be changed.
    #[error("This vault has no vault passphrase")]
    VaultPassphraseNotSet,
    /// The passphrase slot could not be unwrapped with this passphrase.
    #[error("Wrong passphrase")]
    WrongPassphrase,
    /// The vault passphrase is needed: the vault is in passphrase-only mode
    /// (use `unlock_with_vault_passphrase` / `export_account_uri_with_passphrase`),
    /// or a settings change requires the current vault passphrase.
    #[error("The vault passphrase is required")]
    PassphraseRequired,
    /// The vault is in app-password mode: use `unlock_with_app_password` /
    /// `export_account_uri_with_app_password`, or a new app password is needed.
    #[error("The app password is required")]
    AppPasswordRequired,
    /// The app password did not match. The vault stays locked.
    #[error("Wrong app password")]
    WrongAppPassword,
}

impl From<CoreError> for VaultError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::Locked => VaultError::Locked,
            CoreError::AlreadyInitialized => VaultError::AlreadyInitialized,
            CoreError::NotInitialized => VaultError::NotInitialized,
            CoreError::NotFound => VaultError::NotFound,
            CoreError::CorruptedOrWrongKey => VaultError::CorruptedOrWrongKey,
            CoreError::Format(d) => VaultError::UnsupportedFormat { detail: d },
            CoreError::InvalidUri(r) => VaultError::InvalidUri { reason: r },
            CoreError::InvalidInput(r) => VaultError::InvalidInput { reason: r },
            CoreError::QrNotFound => VaultError::QrNotFound,
            CoreError::DuplicateAccount { issuer, label } => VaultError::DuplicateAccount { issuer, label },
            CoreError::ImportUnsupported(r) => VaultError::UnsupportedImportFile { reason: r },
            CoreError::ImportPasswordRequired => VaultError::ImportPasswordRequired,
            CoreError::ImportWrongPassword => VaultError::ImportWrongPassword,
            CoreError::NoRecovery | CoreError::PassphraseSlotRequired => VaultError::VaultPassphraseNotSet,
            CoreError::WrongPassphrase => VaultError::WrongPassphrase,
            CoreError::PassphraseRequired => VaultError::PassphraseRequired,
            CoreError::WrongAppPassword => VaultError::WrongAppPassword,
            CoreError::AppPasswordRequired => VaultError::AppPasswordRequired,
            c @ CoreError::Conflict { .. } => VaultError::Conflict { detail: c.to_string() },
            CoreError::Io(d) => VaultError::Io { detail: d },
            CoreError::Crypto(d) => VaultError::Io { detail: format!("crypto: {d}") },
        }
    }
}

// ----- conversions -----------------------------------------------------------

impl From<OtpType> for OtpTypeDto {
    fn from(t: OtpType) -> Self {
        match t {
            OtpType::Totp => Self::Totp,
            OtpType::Hotp => Self::Hotp,
            OtpType::Steam => Self::Steam,
        }
    }
}
impl From<OtpTypeDto> for OtpType {
    fn from(t: OtpTypeDto) -> Self {
        match t {
            OtpTypeDto::Totp => Self::Totp,
            OtpTypeDto::Hotp => Self::Hotp,
            OtpTypeDto::Steam => Self::Steam,
        }
    }
}
impl From<HashAlgorithm> for HashAlgorithmDto {
    fn from(a: HashAlgorithm) -> Self {
        match a {
            HashAlgorithm::Sha1 => Self::Sha1,
            HashAlgorithm::Sha224 => Self::Sha224,
            HashAlgorithm::Sha256 => Self::Sha256,
            HashAlgorithm::Sha384 => Self::Sha384,
            HashAlgorithm::Sha512 => Self::Sha512,
        }
    }
}
impl From<HashAlgorithmDto> for HashAlgorithm {
    fn from(a: HashAlgorithmDto) -> Self {
        match a {
            HashAlgorithmDto::Sha1 => Self::Sha1,
            HashAlgorithmDto::Sha224 => Self::Sha224,
            HashAlgorithmDto::Sha256 => Self::Sha256,
            HashAlgorithmDto::Sha384 => Self::Sha384,
            HashAlgorithmDto::Sha512 => Self::Sha512,
        }
    }
}
impl From<AccountMeta> for AccountSummary {
    fn from(m: AccountMeta) -> Self {
        AccountSummary {
            id: format_uuid(&m.id),
            issuer: m.issuer,
            label: m.label,
            otp_type: m.otp_type.into(),
            algorithm: m.algorithm.into(),
            digits: m.digits,
            period: m.period,
            counter: m.counter,
            pinned: m.pinned,
            sort_order: m.sort_order,
            tags: m.tags,
        }
    }
}
impl From<VaultSettings> for VaultSettingsDto {
    fn from(s: VaultSettings) -> Self {
        Self {
            auto_lock_secs: s.auto_lock_secs,
            clipboard_clear_secs: s.clipboard_clear_secs,
            lock_on_sleep: s.lock_on_sleep,
        }
    }
}
impl From<VaultSettingsDto> for VaultSettings {
    fn from(s: VaultSettingsDto) -> Self {
        Self {
            auto_lock_secs: s.auto_lock_secs,
            clipboard_clear_secs: s.clipboard_clear_secs,
            lock_on_sleep: s.lock_on_sleep,
        }
    }
}

fn parse_id(id: &str) -> Result<[u8; 16], VaultError> {
    parse_uuid(id).ok_or(VaultError::NotFound)
}

/// Argon2id parameters for passphrase slots and backups (spec: 64 MiB, t=3, p=1).
const KDF: KdfParams = KdfParams::DEFAULT;

/// Minimum length (in characters) of a new vault passphrase.
pub const VAULT_PASSPHRASE_MIN_LEN: u32 = 8;
/// Minimum length (in characters) of a new app password.
pub const APP_PASSWORD_MIN_LEN: u32 = 4;

/// What a change of unlock configuration needs from the user (see
/// [`unlock_change_requirements`]). The engine enforces the same rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct UnlockChangeRequirements {
    /// The current vault passphrase must be given (and is verified against the slot).
    pub vault_passphrase: bool,
    /// A new app password must be given.
    pub new_app_password: bool,
}

/// Whether going from (`from`, `from_bio`) to (`to`, `to_bio`) weakens the
/// protection or changes a secret, and so needs the vault passphrase:
/// turning the keychain on, turning the prompt off, switching between system
/// authentication and an app password, dropping "require Touch ID". Turning
/// the keychain off, or turning system authentication on from no-prompt mode,
/// only strengthens and needs nothing extra. Setting or changing the app
/// password is handled by the caller (always needs the passphrase).
fn change_needs_vault_passphrase(from: CoreUnlockMode, from_bio: bool, to: CoreUnlockMode, to_bio: bool) -> bool {
    use CoreUnlockMode::*;
    match (from, to) {
        (_, PassphraseOnly) => false,
        (Keystore, Keystore) => from_bio && !to_bio,
        (KeystoreNoPrompt, KeystoreNoPrompt) | (KeystoreAppPassword, KeystoreAppPassword) => false,
        (KeystoreNoPrompt, Keystore) => false,
        _ => true,
    }
}

/// The rules [`VaultEngine::set_unlock_mode`] applies when switching from
/// `from` to `to` (ignoring "require Touch ID"). Lets the shell show the right
/// fields before asking.
#[uniffi::export]
pub fn unlock_change_requirements(from: UnlockMode, to: UnlockMode) -> UnlockChangeRequirements {
    let (f, t): (CoreUnlockMode, CoreUnlockMode) = (from.into(), to.into());
    UnlockChangeRequirements {
        vault_passphrase: change_needs_vault_passphrase(f, false, t, false),
        new_app_password: t.requires_app_password() && !f.requires_app_password(),
    }
}

/// Minimum length of a new vault passphrase (characters).
#[uniffi::export]
pub fn vault_passphrase_min_len() -> u32 {
    VAULT_PASSPHRASE_MIN_LEN
}

/// Minimum length of a new app password (characters).
#[uniffi::export]
pub fn app_password_min_len() -> u32 {
    APP_PASSWORD_MIN_LEN
}

fn check_new_vault_passphrase(p: &str) -> Result<(), VaultError> {
    if (p.chars().count() as u32) < VAULT_PASSPHRASE_MIN_LEN {
        return Err(VaultError::InvalidInput {
            reason: format!("the vault passphrase must have at least {VAULT_PASSPHRASE_MIN_LEN} characters"),
        });
    }
    Ok(())
}

fn check_new_app_password(p: &str) -> Result<(), VaultError> {
    if (p.chars().count() as u32) < APP_PASSWORD_MIN_LEN {
        return Err(VaultError::InvalidInput {
            reason: format!("the app password must have at least {APP_PASSWORD_MIN_LEN} characters"),
        });
    }
    Ok(())
}

/// Unwrap the passphrase slot of `header` with `passphrase` and compare the
/// result, in constant time, with `vmk` (slow: Argon2id; call without locks).
fn verify_vault_passphrase(header: &format::VaultHeader, vmk: &[u8], passphrase: &str) -> Result<(), VaultError> {
    let slot = header.recovery.as_ref().ok_or(VaultError::VaultPassphraseNotSet)?;
    let key = slot.unwrap_vmk(&header.vault_id, passphrase)?;
    if !crypto::ct_eq(&key[..], vmk) {
        return Err(VaultError::WrongPassphrase);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

#[derive(uniffi::Object)]
pub struct VaultEngine {
    path: PathBuf,
    inner: RwLock<VaultSession>,
    security: Box<dyn PlatformSecurity>,
    /// Serialises callback-driven state transitions (never held by lock/status/list_codes).
    auth_gate: Mutex<()>,
    /// Incremented by `lock()`; an unlock that started before a `lock()` is discarded.
    lock_epoch: AtomicU64,
}

impl VaultEngine {
    fn read(&self) -> RwLockReadGuard<'_, VaultSession> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }
    fn write(&self) -> RwLockWriteGuard<'_, VaultSession> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }
    fn gate(&self) -> MutexGuard<'_, ()> {
        self.auth_gate.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn require_unlocked(&self) -> Result<(), VaultError> {
        if self.read().is_unlocked() {
            Ok(())
        } else {
            Err(VaultError::Locked)
        }
    }

    /// (VMK copy, vault id, header) of the unlocked vault.
    fn snapshot(&self) -> Result<(crypto::Key32, [u8; 16], format::VaultHeader), VaultError> {
        let s = self.read();
        Ok((s.vmk_copy()?, s.vault_id()?, s.header()?))
    }

    /// Run `f` on the session if it is still the vault `snapshot` saw (it may
    /// have been locked or replaced while Argon2 or a prompt ran).
    fn commit<R>(
        &self,
        vmk: &[u8],
        vault_id: [u8; 16],
        f: impl FnOnce(&mut VaultSession) -> Result<R, CoreError>,
    ) -> Result<R, VaultError> {
        let mut s = self.write();
        if !s.vmk_matches(vmk)? || s.vault_id()? != vault_id {
            return Err(VaultError::Locked);
        }
        Ok(f(&mut s)?)
    }

    /// Re-authentication before handing out something equivalent to the
    /// secrets, for modes whose shell gate is the OS prompt (`Keystore`): the
    /// key loaded with `authenticate_user = true` must equal the in-memory VMK.
    fn reauth_with_os(&self, vault_id: &[u8; 16], vmk: &[u8], reason: String) -> Result<(), VaultError> {
        let key = Zeroizing::new(self.security.load_master_key(format_uuid(vault_id), reason, true)?);
        if !crypto::ct_eq(&key, vmk) {
            return Err(VaultError::Security { source: SecurityError::AuthFailed });
        }
        Ok(())
    }

    /// Store `accts` (parsed outside any lock). A single account errors on
    /// duplicate; several skip duplicates (error only if all are duplicates).
    fn add_parsed(&self, accts: Vec<ImportedAccount>) -> Result<Vec<AccountSummary>, VaultError> {
        let mut s = self.write();
        if accts.len() == 1 {
            Ok(vec![s.add_account(&accts[0])?.into()])
        } else {
            let (added, _skipped) = s.add_accounts(&accts)?;
            Ok(added.into_iter().map(Into::into).collect())
        }
    }
}

#[uniffi::export]
impl VaultEngine {
    /// Create an engine for the vault at `vault_path` (the file need not exist yet).
    #[uniffi::constructor]
    pub fn new(vault_path: String, security: Box<dyn PlatformSecurity>) -> Result<Arc<Self>, VaultError> {
        if vault_path.trim().is_empty() {
            return Err(VaultError::InvalidInput { reason: "empty vault path".into() });
        }
        let path = PathBuf::from(vault_path);
        Ok(Arc::new(Self {
            inner: RwLock::new(VaultSession::new(&path)),
            path,
            security,
            auth_gate: Mutex::new(()),
            lock_epoch: AtomicU64::new(0),
        }))
    }

    pub fn status(&self) -> VaultStatus {
        match self.read().state() {
            VaultState::Uninitialized => VaultStatus::Uninitialized,
            VaultState::Locked => VaultStatus::Locked,
            VaultState::Unlocked => VaultStatus::Unlocked,
        }
    }

    /// Vault id (hyphenated UUID) used as the keystore account name, if a vault exists.
    pub fn vault_id(&self) -> Option<String> {
        self.read().vault_id().ok().map(|id| format_uuid(&id))
    }

    /// Create a new vault and leave it unlocked. The vault passphrase is
    /// mandatory (at least [`VAULT_PASSPHRASE_MIN_LEN`] characters): a random
    /// VMK is wrapped by Argon2id(passphrase) in the header. In the keystore
    /// modes the VMK is also stored via `store_master_key`.
    /// `app_password` (at least [`APP_PASSWORD_MIN_LEN`] characters) is
    /// required exactly for `KeystoreAppPassword`; `require_biometric` only
    /// applies to `Keystore`.
    pub fn initialize(
        &self,
        mode: UnlockMode,
        vault_passphrase: String,
        app_password: Option<String>,
        require_biometric: bool,
    ) -> Result<(), VaultError> {
        let _g = self.gate();
        let vault_passphrase = Zeroizing::new(vault_passphrase);
        let app_password = app_password.map(Zeroizing::new);
        if self.read().state() != VaultState::Uninitialized {
            return Err(VaultError::AlreadyInitialized);
        }
        let mode: CoreUnlockMode = mode.into();
        // Reject inconsistent input before any slow work or keystore access.
        format::VaultHeader::mode_flags(mode, require_biometric)?;
        check_new_vault_passphrase(&vault_passphrase)?;
        match (mode.requires_app_password(), app_password.as_deref()) {
            (true, Some(p)) => check_new_app_password(p)?,
            (true, None) => return Err(VaultError::AppPasswordRequired),
            (false, Some(_)) => {
                return Err(VaultError::InvalidInput {
                    reason: "an app password is only used in app-password mode".into(),
                })
            }
            (false, None) => {}
        }
        let vmk = crypto::generate_vmk();
        let vault_id = model::new_uuid_v4();
        let id_str = format_uuid(&vault_id);
        // Slow (Argon2id) and callback work happens without the session lock.
        let slot = RecoverySlot::create(&vmk, &vault_id, &vault_passphrase, KDF)?;
        let app_hash = match app_password.as_deref() {
            Some(p) => Some(AppPasswordHash::create(p, APP_PASSWORD_KDF)?),
            None => None,
        };
        if mode.uses_keystore() {
            self.security.store_master_key(id_str.clone(), vmk.to_vec(), require_biometric)?;
        }
        let res = self.write().create(vmk, vault_id, mode, require_biometric, slot, app_hash);
        if let Err(e) = res {
            if mode.uses_keystore() {
                let _ = self.security.delete_master_key(id_str);
            }
            return Err(e.into());
        }
        Ok(())
    }

    /// The platform adapter's keystore isolation (for the keychain warning).
    pub fn keystore_isolation(&self) -> KeystoreIsolation {
        self.security.keystore_isolation()
    }

    /// The platform adapter's system authentication (`None` = unavailable).
    pub fn system_authentication(&self) -> BiometricKind {
        self.security.biometric_available()
    }

    /// Unlock mode of the vault on disk (None if uninitialized). Reads only
    /// the header; never touches the keystore.
    pub fn unlock_mode(&self) -> Option<UnlockMode> {
        self.read().unlock_mode().ok().map(Into::into)
    }

    /// Change how the vault is unlocked. Requires Unlocked and a vault
    /// passphrase (`VaultPassphraseNotSet` otherwise: a vault made before the
    /// passphrase was mandatory must set one first).
    ///
    /// `vault_passphrase` is the *current* vault passphrase, verified against
    /// the slot; it is required (`PassphraseRequired`, wrong =>
    /// `WrongPassphrase`) for every change that weakens protection or changes
    /// a secret: keychain on (from `PassphraseOnly`), prompt off (to
    /// `KeystoreNoPrompt`), switching between `Keystore` and
    /// `KeystoreAppPassword`, entering app-password mode or changing its
    /// password, and turning "require Touch ID" off. Keychain off (to
    /// `PassphraseOnly`) and `KeystoreNoPrompt` -> `Keystore` need nothing
    /// extra. See [`unlock_change_requirements`].
    ///
    /// `new_app_password` is required when entering `KeystoreAppPassword`,
    /// optional when already in it (= change the app password), and refused
    /// for other modes. `require_biometric` only applies to `Keystore`.
    ///
    /// Keystore side: entering a keystore mode stores the in-memory VMK via
    /// `store_master_key` *before* the new flags are persisted; going to
    /// `PassphraseOnly` persists first, then deletes the keystore entry.
    pub fn set_unlock_mode(
        &self,
        mode: UnlockMode,
        vault_passphrase: Option<String>,
        new_app_password: Option<String>,
        require_biometric: bool,
    ) -> Result<(), VaultError> {
        let _g = self.gate();
        let vault_passphrase = vault_passphrase.map(Zeroizing::new);
        let new_app_password = new_app_password.map(Zeroizing::new);
        let target: CoreUnlockMode = mode.into();
        let (vmk, vault_id, header) = self.snapshot()?;
        if header.recovery.is_none() {
            return Err(VaultError::VaultPassphraseNotSet);
        }
        let current = header.unlock_mode();
        format::VaultHeader::mode_flags(target, require_biometric)?;
        match (target.requires_app_password(), new_app_password.as_deref()) {
            (true, Some(p)) => check_new_app_password(p)?,
            (true, None) if !current.requires_app_password() => return Err(VaultError::AppPasswordRequired),
            (false, Some(_)) => {
                return Err(VaultError::InvalidInput {
                    reason: "an app password is only used in app-password mode".into(),
                })
            }
            _ => {}
        }
        let needs_passphrase = new_app_password.is_some()
            || change_needs_vault_passphrase(current, header.biometric(), target, require_biometric);
        if needs_passphrase {
            let p = vault_passphrase.as_deref().filter(|p| !p.is_empty()).ok_or(VaultError::PassphraseRequired)?;
            verify_vault_passphrase(&header, &vmk[..], p)?; // slow, no lock held
        }
        let app_hash = match new_app_password.as_deref() {
            Some(p) => Some(AppPasswordHash::create(p, APP_PASSWORD_KDF)?), // slow, no lock held
            None => None,
        };
        let id_str = format_uuid(&vault_id);
        let commit = |hash: Option<AppPasswordHash>| {
            self.commit(&vmk[..], vault_id, |s| s.set_unlock_mode(target, require_biometric, hash))
        };
        if target == CoreUnlockMode::PassphraseOnly {
            commit(None)?;
            return match self.security.delete_master_key(id_str) {
                Ok(()) | Err(SecurityError::NotFound) => Ok(()),
                Err(e) => Err(e.into()),
            };
        }
        self.security.store_master_key(id_str.clone(), vmk.to_vec(), require_biometric)?;
        if let Err(e) = commit(app_hash) {
            // Undo what the store changed.
            if current == CoreUnlockMode::PassphraseOnly {
                let _ = self.security.delete_master_key(id_str);
            } else {
                let _ = self.security.store_master_key(id_str, vmk.to_vec(), header.biometric());
            }
            return Err(e);
        }
        Ok(())
    }

    /// Change the app password (app-password mode only). Needs the current
    /// vault passphrase. Same as `set_unlock_mode(KeystoreAppPassword, ..)`.
    pub fn change_app_password(&self, vault_passphrase: String, new_app_password: String) -> Result<(), VaultError> {
        if self.read().unlock_mode()? != CoreUnlockMode::KeystoreAppPassword {
            return Err(VaultError::InvalidInput { reason: "the vault does not use an app password".into() });
        }
        self.set_unlock_mode(UnlockMode::KeystoreAppPassword, Some(vault_passphrase), Some(new_app_password), false)
    }

    /// Load the VMK from the OS keystore and unlock. In `Keystore` mode the
    /// adapter authenticates the user (`authenticate_user = true`); in
    /// `KeystoreNoPrompt` mode it must not. Fails fast, without touching the
    /// keystore, with `PassphraseRequired` in passphrase-only mode and
    /// `AppPasswordRequired` in app-password mode.
    pub fn unlock(&self, prompt_reason: String) -> Result<(), VaultError> {
        let _g = self.gate();
        if self.read().is_unlocked() {
            return Ok(());
        }
        // Unauthenticated header read: it only selects the unlock path. The
        // mode is re-checked against the authenticated header below.
        let header = core_vault::read_header(&self.path)?;
        let mode = header.unlock_mode();
        match mode {
            CoreUnlockMode::PassphraseOnly => return Err(VaultError::PassphraseRequired),
            CoreUnlockMode::KeystoreAppPassword => return Err(VaultError::AppPasswordRequired),
            CoreUnlockMode::Keystore | CoreUnlockMode::KeystoreNoPrompt => {}
        }
        let epoch = self.lock_epoch.load(Ordering::SeqCst);
        let key = Zeroizing::new(self.security.load_master_key(
            format_uuid(&header.vault_id),
            prompt_reason,
            mode.authenticates_user(),
        )?);
        let vmk = crypto::key_from_slice(&key)?;
        let mut s = self.write();
        if self.lock_epoch.load(Ordering::SeqCst) != epoch {
            // lock() was requested (e.g. system sleep) while the prompt was up.
            return Err(VaultError::Locked);
        }
        // The file may have been swapped between the header read and the
        // authenticated open (e.g. a NO_PROMPT copy shown first to skip the
        // prompt, then the real file). Only accept the mode we acted on.
        s.unlock_with_check(vmk, |h, _| {
            if h.unlock_mode() != mode {
                return Err(CoreError::Conflict { expected: header.revision, found: h.revision });
            }
            Ok(())
        })
        .map_err(|e| match e {
            CoreError::Conflict { .. } => {
                VaultError::Conflict { detail: "the unlock mode changed during unlock".into() }
            }
            e => e.into(),
        })
    }

    /// Unlock a `KeystoreAppPassword` vault: the VMK is read from the OS
    /// keystore *without* asking the adapter to authenticate, the payload is
    /// decrypted, and `app_password` is checked (constant time) against the
    /// Argon2id hash inside it. Only if it matches does the vault become
    /// Unlocked; otherwise everything is dropped (`WrongAppPassword`) and no
    /// code or metadata has been exposed. Throttling is up to the shell.
    pub fn unlock_with_app_password(&self, app_password: String) -> Result<(), VaultError> {
        let _g = self.gate();
        let app_password = Zeroizing::new(app_password);
        if self.read().is_unlocked() {
            return Ok(());
        }
        let header = core_vault::read_header(&self.path)?;
        if header.unlock_mode() != CoreUnlockMode::KeystoreAppPassword {
            return Err(VaultError::InvalidInput { reason: "the vault does not use an app password".into() });
        }
        let epoch = self.lock_epoch.load(Ordering::SeqCst);
        let key = Zeroizing::new(self.security.load_master_key(format_uuid(&header.vault_id), String::new(), false)?);
        let vmk = crypto::key_from_slice(&key)?;
        // Decrypt and verify outside the session lock (Argon2id is slow).
        let bytes = std::fs::read(&self.path).map_err(|e| VaultError::Io { detail: e.to_string() })?;
        let (h, payload) = format::open_vault(&bytes, &vmk)?;
        if h.unlock_mode() != CoreUnlockMode::KeystoreAppPassword {
            return Err(VaultError::Conflict { detail: "the unlock mode changed during unlock".into() });
        }
        let verified = payload.app_password.clone().ok_or(VaultError::WrongAppPassword)?;
        drop(payload);
        verified.verify(&app_password)?;
        let mut s = self.write();
        if self.lock_epoch.load(Ordering::SeqCst) != epoch {
            return Err(VaultError::Locked);
        }
        // Re-open under the lock and accept it only if it is still an
        // app-password vault carrying the very hash we just verified.
        s.unlock_with_check(vmk, |h, p| {
            if h.unlock_mode() == CoreUnlockMode::KeystoreAppPassword && p.app_password.as_ref() == Some(&verified) {
                Ok(())
            } else {
                Err(CoreError::Conflict { expected: header.revision, found: h.revision })
            }
        })
        .map_err(|e| match e {
            CoreError::Conflict { .. } => VaultError::Conflict { detail: "the vault changed during unlock".into() },
            e => e.into(),
        })
    }

    /// Unlock with the vault passphrase; works in every mode. If
    /// `rebind_os_keystore` (keystore modes only, ignored in passphrase-only
    /// mode) the VMK is stored again in the OS keystore, replacing any stale
    /// entry, before unlocking: the repair path for a missing keychain item.
    /// Wrong passphrase => `WrongPassphrase`; no passphrase =>
    /// `VaultPassphraseNotSet`.
    pub fn unlock_with_vault_passphrase(&self, passphrase: String, rebind_os_keystore: bool) -> Result<(), VaultError> {
        let _g = self.gate();
        let passphrase = Zeroizing::new(passphrase);
        let epoch = self.lock_epoch.load(Ordering::SeqCst);
        let (header, vmk) = core_vault::recover_vmk(&self.path, &passphrase)?;
        // Verify the recovered key actually opens the payload before touching the keystore.
        let bytes = std::fs::read(&self.path).map_err(|e| VaultError::Io { detail: e.to_string() })?;
        format::open_vault(&bytes, &vmk)?;
        if rebind_os_keystore && header.unlock_mode().uses_keystore() {
            let id_str = format_uuid(&header.vault_id);
            match self.security.delete_master_key(id_str.clone()) {
                Ok(()) | Err(SecurityError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
            self.security.store_master_key(id_str, vmk.to_vec(), header.biometric())?;
        }
        let mut s = self.write();
        if self.lock_epoch.load(Ordering::SeqCst) != epoch {
            return Err(VaultError::Locked);
        }
        s.unlock(vmk)?;
        Ok(())
    }

    /// Drop and zeroize the VMK, payload and any staged import immediately.
    pub fn lock(&self) {
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        self.write().lock();
    }

    /// Record user activity (for auto-lock).
    pub fn note_activity(&self, now_unix: u64) {
        self.write().touch(now_unix);
    }

    /// Lock if `auto_lock_secs` elapsed since the last activity. Returns true if it locked.
    pub fn lock_if_idle(&self, now_unix: u64) -> bool {
        let locked = self.write().lock_if_idle(now_unix);
        if locked {
            self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        }
        locked
    }

    /// Rendered codes (UI hot path; pure in-memory, no disk or keystore access).
    pub fn list_codes(&self, now_unix: u64, query: Option<String>) -> Result<Vec<AccountCodeView>, VaultError> {
        let entries = self.read().codes(now_unix, query.as_deref())?;
        Ok(entries
            .into_iter()
            .map(|e| AccountCodeView {
                account: e.meta.into(),
                code: e.code,
                remaining_secs: e.remaining_secs,
                next_code: e.next_code,
            })
            .collect())
    }

    /// Computes the code in Rust and hands it to `copy_concealed`. For HOTP the
    /// counter is advanced and persisted *before* the code is handed out.
    pub fn copy_code(&self, account_id: String, now_unix: u64) -> Result<(), VaultError> {
        let id = parse_id(&account_id)?;
        let (code, clear) = {
            let mut s = self.write();
            let code = s.take_code(&id, now_unix)?;
            (code, s.settings()?.clipboard_clear_secs)
        };
        self.security.copy_concealed(code.to_string(), clear)?;
        Ok(())
    }

    pub fn import_uri(&self, uri: String) -> Result<Vec<AccountSummary>, VaultError> {
        let uri = Zeroizing::new(uri);
        self.require_unlocked()?;
        let accts = uri::parse_any(&uri)?;
        self.add_parsed(accts)
    }

    pub fn import_qr_rgba(&self, width: u32, height: u32, rgba: Vec<u8>) -> Result<Vec<AccountSummary>, VaultError> {
        self.require_unlocked()?;
        let texts = qr::decode_rgba(width, height, &rgba)?;
        let mut accts = Vec::new();
        let mut last_err = None;
        for t in texts {
            let t = Zeroizing::new(t);
            match uri::parse_any(&t) {
                Ok(a) => accts.extend(a),
                Err(e) => last_err = Some(e),
            }
        }
        if accts.is_empty() {
            return Err(last_err.map(Into::into).unwrap_or(VaultError::QrNotFound));
        }
        self.add_parsed(accts)
    }

    pub fn add_manual(&self, input: ManualAccountInput) -> Result<AccountSummary, VaultError> {
        let b32 = Zeroizing::new(input.base32_secret);
        let secret =
            otp::decode_base32(&b32).map_err(|e| VaultError::InvalidInput { reason: format!("secret: {e}") })?;
        let mut params = OtpParams {
            otp_type: input.otp_type.into(),
            algorithm: input.algorithm.into(),
            digits: input.digits,
            period: if input.period == 0 { 30 } else { input.period },
            counter: input.counter,
        };
        otp::validate_params(&mut params)?;
        if input.issuer.trim().is_empty() && input.label.trim().is_empty() {
            return Err(VaultError::InvalidInput { reason: "issuer or label required".into() });
        }
        let acct = ImportedAccount { issuer: input.issuer, label: input.label, secret, params, tags: input.tags };
        Ok(self.write().add_account(&acct)?.into())
    }

    pub fn update_account(&self, account_id: String, patch: AccountPatch) -> Result<AccountSummary, VaultError> {
        let id = parse_id(&account_id)?;
        let p = core_vault::AccountPatch {
            issuer: patch.issuer,
            label: patch.label,
            pinned: patch.pinned,
            sort_order: patch.sort_order,
            tags: patch.tags,
        };
        Ok(self.write().update_account(&id, p)?.into())
    }

    pub fn delete_account(&self, account_id: String) -> Result<(), VaultError> {
        let id = parse_id(&account_id)?;
        Ok(self.write().delete_account(&id)?)
    }

    /// Persist a new display order (ids not listed keep their order after these).
    pub fn reorder_accounts(&self, ordered_ids: Vec<String>) -> Result<(), VaultError> {
        let ids = ordered_ids.iter().map(|s| parse_id(s)).collect::<Result<Vec<_>, _>>()?;
        Ok(self.write().reorder(&ids)?)
    }

    pub fn get_settings(&self) -> Result<VaultSettingsDto, VaultError> {
        Ok(self.read().settings()?.into())
    }

    pub fn update_settings(&self, settings: VaultSettingsDto) -> Result<(), VaultError> {
        Ok(self.write().update_settings(settings.into())?)
    }

    /// Whether the vault has a vault passphrase (works while locked). Vaults
    /// made before the passphrase was mandatory may not; the shell must then
    /// have the user set one (`set_vault_passphrase`) right after unlocking.
    pub fn has_vault_passphrase(&self) -> bool {
        self.read().has_recovery().unwrap_or(false)
    }

    /// Set the vault passphrase of a vault that has none (the migration path
    /// for vaults from before it was mandatory). Requires Unlocked. Since the
    /// passphrase opens the vault anywhere, it needs the same
    /// re-authentication as exporting a secret: the OS prompt in `Keystore`
    /// mode (with `auth_reason`), nothing in `KeystoreNoPrompt` mode. Fails
    /// with `InvalidInput` if a passphrase already exists (use
    /// `change_vault_passphrase`).
    pub fn set_vault_passphrase(&self, new_passphrase: String, auth_reason: String) -> Result<(), VaultError> {
        let _g = self.gate();
        let new_passphrase = Zeroizing::new(new_passphrase);
        let (vmk, vault_id, header) = self.snapshot()?;
        if header.recovery.is_some() {
            return Err(VaultError::InvalidInput {
                reason: "a vault passphrase is already set; change it with the current one".into(),
            });
        }
        check_new_vault_passphrase(&new_passphrase)?;
        if header.unlock_mode().authenticates_user() {
            self.reauth_with_os(&vault_id, &vmk[..], auth_reason)?;
        }
        let slot = RecoverySlot::create(&vmk, &vault_id, &new_passphrase, KDF)?; // slow, no lock held
        self.commit(&vmk[..], vault_id, |s| s.set_passphrase_slot(slot))
    }

    /// Replace the vault passphrase. `current` is verified against the slot
    /// (`WrongPassphrase`). The VMK is unchanged, so the keystore entry and
    /// the payload are not re-encrypted. It cannot be removed.
    pub fn change_vault_passphrase(&self, current: String, new_passphrase: String) -> Result<(), VaultError> {
        let _g = self.gate();
        let current = Zeroizing::new(current);
        let new_passphrase = Zeroizing::new(new_passphrase);
        let (vmk, vault_id, header) = self.snapshot()?;
        verify_vault_passphrase(&header, &vmk[..], &current)?; // slow, no lock held
        check_new_vault_passphrase(&new_passphrase)?;
        let slot = RecoverySlot::create(&vmk, &vault_id, &new_passphrase, KDF)?;
        self.commit(&vmk[..], vault_id, |s| s.set_passphrase_slot(slot))
    }

    /// Standalone encrypted backup (Argon2id + XChaCha20-Poly1305).
    pub fn export_encrypted_backup(&self, passphrase: String) -> Result<Vec<u8>, VaultError> {
        let passphrase = Zeroizing::new(passphrase);
        let records = self.read().accounts_for_backup()?;
        Ok(format::seal_backup(&records, &passphrase, KDF, vault_core::unix_now())?)
    }

    /// Merge a backup blob into the vault (duplicates skipped). Returns number added.
    pub fn import_encrypted_backup(&self, blob: Vec<u8>, passphrase: String) -> Result<u32, VaultError> {
        let passphrase = Zeroizing::new(passphrase);
        self.require_unlocked()?;
        let payload = format::open_backup(&blob, &passphrase)?;
        Ok(self.write().merge_backup(&payload.accounts)?)
    }

    /// Re-authenticates before exposing a raw otpauth:// URI, according to
    /// the mode: `Keystore` re-verifies OS auth via `load_master_key`
    /// (compared in constant time with the in-memory VMK); `KeystoreNoPrompt`
    /// has no in-app authentication, so the URI is returned without calling
    /// the adapter. `PassphraseOnly` => `PassphraseRequired` (use
    /// `export_account_uri_with_passphrase`), `KeystoreAppPassword` =>
    /// `AppPasswordRequired` (use `export_account_uri_with_app_password`).
    pub fn export_account_uri(&self, account_id: String, auth_reason: String) -> Result<String, VaultError> {
        let id = parse_id(&account_id)?;
        let (vault_id, vmk) = {
            let s = self.read();
            s.account(&id)?; // fail fast before prompting
            match s.unlock_mode()? {
                CoreUnlockMode::PassphraseOnly => return Err(VaultError::PassphraseRequired),
                CoreUnlockMode::KeystoreAppPassword => return Err(VaultError::AppPasswordRequired),
                CoreUnlockMode::KeystoreNoPrompt => return Ok(s.export_uri(&id)?.to_string()),
                CoreUnlockMode::Keystore => {}
            }
            (s.vault_id()?, s.vmk_copy()?)
        };
        self.reauth_with_os(&vault_id, &vmk[..], auth_reason)?;
        let s = self.read();
        if !s.vmk_matches(&vmk[..])? {
            return Err(VaultError::Locked);
        }
        Ok(s.export_uri(&id)?.to_string())
    }

    /// Re-authenticate with the app password (checked against the hash in the
    /// unlocked payload) before exposing a raw otpauth:// URI. App-password
    /// mode only.
    pub fn export_account_uri_with_app_password(
        &self,
        account_id: String,
        app_password: String,
    ) -> Result<String, VaultError> {
        let app_password = Zeroizing::new(app_password);
        let id = parse_id(&account_id)?;
        let (hash, vmk) = {
            let s = self.read();
            s.account(&id)?;
            if s.unlock_mode()? != CoreUnlockMode::KeystoreAppPassword {
                return Err(VaultError::InvalidInput { reason: "the vault does not use an app password".into() });
            }
            (s.app_password_hash()?.ok_or(VaultError::WrongAppPassword)?, s.vmk_copy()?)
        };
        hash.verify(&app_password)?; // slow, no lock held
        let s = self.read();
        if !s.vmk_matches(&vmk[..])? {
            return Err(VaultError::Locked);
        }
        Ok(s.export_uri(&id)?.to_string())
    }

    /// Re-authenticate with the vault passphrase (unwrapping the passphrase
    /// slot and comparing, in constant time, with the in-memory VMK) before
    /// exposing a raw otpauth:// URI. Works in every mode that has a vault
    /// passphrase; it is the way for passphrase-only vaults.
    pub fn export_account_uri_with_passphrase(
        &self,
        account_id: String,
        passphrase: String,
    ) -> Result<String, VaultError> {
        let passphrase = Zeroizing::new(passphrase);
        let id = parse_id(&account_id)?;
        let (header, vmk) = {
            let s = self.read();
            s.account(&id)?;
            (s.header()?, s.vmk_copy()?)
        };
        verify_vault_passphrase(&header, &vmk[..], &passphrase)?; // slow, no lock held
        let s = self.read();
        if !s.vmk_matches(&vmk[..])? {
            return Err(VaultError::Locked);
        }
        Ok(s.export_uri(&id)?.to_string())
    }

    /// Parse an import file (2FAS `.2fas` JSON, optionally password protected,
    /// or text with otpauth:// / otpauth-migration:// URIs, one per line) and
    /// keep the parsed accounts in memory. Secrets never cross the FFI.
    pub fn stage_import(&self, content: String, password: Option<String>) -> Result<Vec<ImportCandidate>, VaultError> {
        let content = Zeroizing::new(content);
        let password = password.map(Zeroizing::new);
        self.require_unlocked()?;
        let accts = import::parse_import(&content, password.as_deref().map(|s| s.as_str()))?;
        let cands = self.write().stage_import(accts)?;
        Ok(cands
            .into_iter()
            .map(|c| ImportCandidate {
                index: c.index,
                issuer: c.issuer,
                label: c.label,
                otp_type: c.otp_type.into(),
                algorithm: c.algorithm.into(),
                digits: c.digits,
                period: c.period,
                duplicate: c.duplicate,
            })
            .collect())
    }

    /// Add the selected staged entries (duplicates skipped). Returns number added.
    pub fn commit_import(&self, indices: Vec<u32>) -> Result<u32, VaultError> {
        Ok(self.write().commit_import(&indices)?)
    }

    /// Discard (and zeroize) staged import entries.
    pub fn cancel_import(&self) {
        self.write().cancel_import();
    }

    /// Delete the vault file (+ .bak) and its OS keystore entry. Irreversible.
    pub fn reset(&self) -> Result<(), VaultError> {
        let _g = self.gate();
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        let vault_id = {
            let mut s = self.write();
            let id = s.vault_id().ok();
            s.destroy()?;
            id
        };
        if let Some(id) = vault_id {
            match self.security.delete_master_key(format_uuid(&id)) {
                Ok(()) | Err(SecurityError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

/// Library version, for diagnostics.
#[uniffi::export]
pub fn vault_core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

// Re-export for the CLI / tests.
pub use vault_core;

#[cfg(test)]
mod tests;
