//! `.d2fa` binary vault format and standalone encrypted backup blobs.
//!
//! Vault wire layout (everything before CIPHERTEXT is AAD):
//! ```text
//! MAGIC "D2FA"            4
//! FORMAT_VERSION u16 LE   2   (1)
//! CIPHER_ID u8            1   (1 = XChaCha20-Poly1305)
//! FLAGS u8                1   (bit0 RECOVERY, bit1 BIOMETRIC, bit2 PASSPHRASE_ONLY, bit3 NO_PROMPT,
//!                              bit4 APP_PASSWORD)
//! VAULT_ID                16  (UUIDv4)
//! REVISION u64 LE         8
//! HEADER_META_LEN u32 LE  4
//! HEADER_META (CBOR)      HEADER_META_LEN
//! PAYLOAD_NONCE           24
//! CIPHERTEXT              N (multiple of 4096)  = [u32 LE len] || CBOR(VaultPayload) || zero pad
//! POLY1305_TAG            16
//! ```
//!
//! Backup blob layout (everything before CIPHERTEXT is AAD):
//! ```text
//! MAGIC "D2FB" 4 | VERSION u16 LE 2 | CIPHER_ID u8 1 | RESERVED u8 1 (0)
//! SALT 32 | M_KIB u32 LE | T_COST u32 LE | P_COST u32 LE | NONCE 24
//! CIPHERTEXT (padded like the vault: [u32 len] || CBOR(BackupPayload) || pad) | TAG 16
//! ```
//! backup_key = Argon2id(passphrase, SALT, M_KIB, T_COST, P_COST).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{self, KdfParams, Key32, KEY_LEN, TAG_LEN, XNONCE_LEN};
use crate::error::{CoreError, Result};
use crate::model::{AccountRecord, VaultPayload};

pub const MAGIC: &[u8; 4] = b"D2FA";
pub const BACKUP_MAGIC: &[u8; 4] = b"D2FB";
pub const FORMAT_VERSION: u16 = 1;
pub const CIPHER_XCHACHA20POLY1305: u8 = 0x01;
pub const FLAG_RECOVERY: u8 = 0b01;
pub const FLAG_BIOMETRIC: u8 = 0b10;
/// Passphrase-only unlock mode: the VMK is not kept in the OS keystore; the
/// Argon2id slot in HEADER_META (the "recovery" slot) is the only way in.
/// Requires FLAG_RECOVERY.
pub const FLAG_PASSPHRASE_ONLY: u8 = 0b100;
/// Keystore mode without in-app user authentication: the shell reads the VMK
/// from the OS keystore without showing a Touch ID / password prompt (the OS
/// login session is the only protection). Mutually exclusive with
/// FLAG_PASSPHRASE_ONLY and FLAG_BIOMETRIC. Added after format v1 shipped;
/// vaults written before have this bit clear and behave as before.
pub const FLAG_NO_PROMPT: u8 = 0b1000;
/// Keystore mode gated by an app password: the VMK is read from the OS
/// keystore without OS authentication, and the engine checks the app password
/// against the Argon2id hash inside the encrypted payload before exposing
/// anything. Mutually exclusive with FLAG_PASSPHRASE_ONLY, FLAG_NO_PROMPT and
/// FLAG_BIOMETRIC; requires FLAG_RECOVERY (a vault passphrase). Added after
/// FLAG_NO_PROMPT; older builds refuse such vaults ("unknown header flags").
pub const FLAG_APP_PASSWORD: u8 = 0b1_0000;
pub const KNOWN_FLAGS: u8 = FLAG_RECOVERY | FLAG_BIOMETRIC | FLAG_PASSPHRASE_ONLY | FLAG_NO_PROMPT | FLAG_APP_PASSWORD;
/// Flags that are set by policy (the RECOVERY bit is derived from the slot).
pub const MODE_FLAGS: u8 = FLAG_BIOMETRIC | FLAG_PASSPHRASE_ONLY | FLAG_NO_PROMPT | FLAG_APP_PASSWORD;

/// How the vault is unlocked (recorded in the authenticated header FLAGS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockMode {
    /// VMK in the OS keystore (default); the shell authenticates the user
    /// (Touch ID / login password) before reading it. Optional recovery slot.
    Keystore,
    /// VMK only in the Argon2id passphrase slot.
    PassphraseOnly,
    /// VMK in the OS keystore, read without any in-app authentication
    /// (FLAG_NO_PROMPT). Optional recovery slot.
    KeystoreNoPrompt,
    /// VMK in the OS keystore, read without OS authentication; the engine
    /// verifies an app password (hash in the encrypted payload) before the
    /// vault counts as unlocked (FLAG_APP_PASSWORD). Passphrase slot required.
    KeystoreAppPassword,
}

impl UnlockMode {
    /// Whether the VMK is kept in the OS keystore in this mode.
    pub fn uses_keystore(self) -> bool {
        !matches!(self, UnlockMode::PassphraseOnly)
    }

    /// Whether the shell must authenticate the user (Touch ID / login
    /// password) before handing out the keystore entry. False for
    /// `KeystoreNoPrompt` and `KeystoreAppPassword` (the engine checks the app
    /// password itself); irrelevant for `PassphraseOnly`.
    pub fn authenticates_user(self) -> bool {
        matches!(self, UnlockMode::Keystore | UnlockMode::PassphraseOnly)
    }

    /// Whether unlocking (and secret export) needs the app password.
    pub fn requires_app_password(self) -> bool {
        matches!(self, UnlockMode::KeystoreAppPassword)
    }
}

/// Reject mode-bit combinations involving FLAG_NO_PROMPT / FLAG_APP_PASSWORD
/// that no writer produces.
fn check_mode_flags(flags: u8) -> Result<()> {
    let bad = |m: &str| Err(CoreError::Format(m.to_string()));
    if flags & FLAG_NO_PROMPT != 0 && flags & FLAG_PASSPHRASE_ONLY != 0 {
        return bad("no-prompt and passphrase-only flags are mutually exclusive");
    }
    if flags & FLAG_NO_PROMPT != 0 && flags & FLAG_BIOMETRIC != 0 {
        return bad("no-prompt and biometric flags are mutually exclusive");
    }
    if flags & FLAG_APP_PASSWORD != 0 && flags & (FLAG_PASSPHRASE_ONLY | FLAG_NO_PROMPT | FLAG_BIOMETRIC) != 0 {
        return bad("app-password flag combined with another mode flag");
    }
    // (PASSPHRASE_ONLY | BIOMETRIC is never written, but it was not rejected
    // before FLAG_NO_PROMPT existed, so it stays accepted for compatibility.)
    Ok(())
}
pub const PAD_BLOCK: usize = 4096;
/// Fixed-size header prefix before HEADER_META.
pub const FIXED_PREFIX_LEN: usize = 4 + 2 + 1 + 1 + 16 + 8 + 4;
const MAX_META_LEN: usize = 64 * 1024;
const RECOVERY_WRAP_INFO: &[u8] = b"d2fa-v1-recovery";

/// Optional recovery slot: a second copy of the VMK wrapped under an
/// Argon2id-derived key.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoverySlot {
    pub salt: [u8; 32],
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub wrap_nonce: [u8; 24],
    pub wrapped_vmk: [u8; 48],
}

impl std::fmt::Debug for RecoverySlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoverySlot")
            .field("m_kib", &self.m_kib)
            .field("t_cost", &self.t_cost)
            .field("p_cost", &self.p_cost)
            .finish_non_exhaustive()
    }
}

impl RecoverySlot {
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams { m_kib: self.m_kib, t_cost: self.t_cost, p_cost: self.p_cost }
    }

    fn wrap_aad(vault_id: &[u8; 16]) -> Vec<u8> {
        let mut aad = RECOVERY_WRAP_INFO.to_vec();
        aad.extend_from_slice(vault_id);
        aad
    }

    /// Wrap `vmk` under Argon2id(passphrase). Slow (Argon2id).
    pub fn create(vmk: &[u8; KEY_LEN], vault_id: &[u8; 16], passphrase: &str, params: KdfParams) -> Result<Self> {
        if passphrase.is_empty() {
            return Err(CoreError::InvalidInput("recovery passphrase must not be empty".into()));
        }
        let salt: [u8; 32] = crypto::random_array();
        let wrap_nonce: [u8; 24] = crypto::random_array();
        let kek = crypto::argon2id(passphrase.as_bytes(), &salt, params)?;
        let ct = crypto::seal(&kek, &wrap_nonce, &Self::wrap_aad(vault_id), &vmk[..])?;
        let wrapped_vmk: [u8; 48] = ct.try_into().map_err(|_| CoreError::Crypto("wrap length".into()))?;
        Ok(Self { salt, m_kib: params.m_kib, t_cost: params.t_cost, p_cost: params.p_cost, wrap_nonce, wrapped_vmk })
    }

    /// Unwrap the VMK. Wrong passphrase => `WrongPassphrase` (a tampered slot
    /// is indistinguishable from a wrong passphrase and reports the same).
    pub fn unwrap_vmk(&self, vault_id: &[u8; 16], passphrase: &str) -> Result<Key32> {
        let kek = crypto::argon2id(passphrase.as_bytes(), &self.salt, self.kdf_params())?;
        let pt = crypto::open(&kek, &self.wrap_nonce, &Self::wrap_aad(vault_id), &self.wrapped_vmk)
            .map_err(|_| CoreError::WrongPassphrase)?;
        crypto::key_from_slice(&pt)
    }
}

#[derive(Serialize, Deserialize)]
struct RecoverySlotCbor {
    #[serde(with = "serde_bytes")]
    salt: Vec<u8>,
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
    #[serde(with = "serde_bytes")]
    wrap_nonce: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wrapped_vmk: Vec<u8>,
}

#[derive(Serialize, Deserialize, Default)]
struct HeaderMetaCbor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<RecoverySlotCbor>,
}

/// Decoded vault header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeader {
    pub flags: u8,
    pub vault_id: [u8; 16],
    pub revision: u64,
    pub recovery: Option<RecoverySlot>,
    pub payload_nonce: [u8; 24],
}

impl VaultHeader {
    pub fn biometric(&self) -> bool {
        self.flags & FLAG_BIOMETRIC != 0
    }

    pub fn unlock_mode(&self) -> UnlockMode {
        if self.flags & FLAG_PASSPHRASE_ONLY != 0 {
            UnlockMode::PassphraseOnly
        } else if self.flags & FLAG_NO_PROMPT != 0 {
            UnlockMode::KeystoreNoPrompt
        } else if self.flags & FLAG_APP_PASSWORD != 0 {
            UnlockMode::KeystoreAppPassword
        } else {
            UnlockMode::Keystore
        }
    }

    /// Mode bits for `mode` (+ `biometric`, only meaningful for `Keystore`).
    /// Inconsistent combinations are rejected.
    pub fn mode_flags(mode: UnlockMode, biometric: bool) -> Result<u8> {
        match (mode, biometric) {
            (UnlockMode::Keystore, true) => Ok(FLAG_BIOMETRIC),
            (UnlockMode::Keystore, false) => Ok(0),
            (UnlockMode::PassphraseOnly, false) => Ok(FLAG_PASSPHRASE_ONLY),
            (UnlockMode::KeystoreNoPrompt, false) => Ok(FLAG_NO_PROMPT),
            (UnlockMode::KeystoreAppPassword, false) => Ok(FLAG_APP_PASSWORD),
            (_, true) => Err(CoreError::InvalidInput("require-biometric applies only to keystore mode".into())),
        }
    }

    /// Recompute the RECOVERY bit from the slot and check mode invariants.
    pub fn normalize_flags(&mut self) -> Result<()> {
        check_mode_flags(self.flags).map_err(|_| CoreError::InvalidInput("inconsistent unlock mode flags".into()))?;
        self.flags = (self.flags & MODE_FLAGS) | if self.recovery.is_some() { FLAG_RECOVERY } else { 0 };
        if self.flags & (FLAG_PASSPHRASE_ONLY | FLAG_APP_PASSWORD) != 0 && self.recovery.is_none() {
            return Err(CoreError::PassphraseSlotRequired);
        }
        Ok(())
    }

    fn encode_meta(&self) -> Result<Vec<u8>> {
        let meta = HeaderMetaCbor {
            recovery: self.recovery.as_ref().map(|r| RecoverySlotCbor {
                salt: r.salt.to_vec(),
                m_kib: r.m_kib,
                t_cost: r.t_cost,
                p_cost: r.p_cost,
                wrap_nonce: r.wrap_nonce.to_vec(),
                wrapped_vmk: r.wrapped_vmk.to_vec(),
            }),
        };
        let mut out = Vec::new();
        ciborium::into_writer(&meta, &mut out).map_err(|e| CoreError::Format(format!("meta encode: {e}")))?;
        Ok(out)
    }

    /// Serialise the header (= AAD).
    pub fn encode(&self) -> Result<Vec<u8>> {
        let meta = self.encode_meta()?;
        let mut out = Vec::with_capacity(FIXED_PREFIX_LEN + meta.len() + XNONCE_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.push(CIPHER_XCHACHA20POLY1305);
        out.push(self.flags);
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.revision.to_le_bytes());
        out.extend_from_slice(&(meta.len() as u32).to_le_bytes());
        out.extend_from_slice(&meta);
        out.extend_from_slice(&self.payload_nonce);
        Ok(out)
    }

    /// Parse the header of a vault file. Returns the header and the AAD length.
    /// Performs no authentication: callers must still open the AEAD.
    pub fn parse(bytes: &[u8]) -> Result<(VaultHeader, usize)> {
        let bad = |m: &str| CoreError::Format(m.to_string());
        if bytes.len() < FIXED_PREFIX_LEN {
            return Err(bad("file too short"));
        }
        if &bytes[0..4] != MAGIC {
            return Err(bad("bad magic (not a .d2fa vault)"));
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != FORMAT_VERSION {
            return Err(CoreError::Format(format!("unsupported format version {version}")));
        }
        if bytes[6] != CIPHER_XCHACHA20POLY1305 {
            return Err(CoreError::Format(format!("unsupported cipher id {}", bytes[6])));
        }
        let flags = bytes[7];
        if flags & !KNOWN_FLAGS != 0 {
            return Err(bad("unknown header flags"));
        }
        check_mode_flags(flags)?;
        let vault_id: [u8; 16] = bytes[8..24].try_into().unwrap();
        let revision = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let meta_len = u32::from_le_bytes(bytes[32..36].try_into().unwrap()) as usize;
        if meta_len > MAX_META_LEN {
            return Err(bad("header meta too large"));
        }
        let aad_len = FIXED_PREFIX_LEN + meta_len + XNONCE_LEN;
        if bytes.len() < aad_len + TAG_LEN {
            return Err(bad("file truncated"));
        }
        let meta_bytes = &bytes[FIXED_PREFIX_LEN..FIXED_PREFIX_LEN + meta_len];
        let meta: HeaderMetaCbor =
            ciborium::from_reader(meta_bytes).map_err(|e| CoreError::Format(format!("header meta: {e}")))?;
        let recovery = match meta.recovery {
            None => None,
            Some(r) => Some(RecoverySlot {
                salt: r.salt.try_into().map_err(|_| bad("recovery salt length"))?,
                m_kib: r.m_kib,
                t_cost: r.t_cost,
                p_cost: r.p_cost,
                wrap_nonce: r.wrap_nonce.try_into().map_err(|_| bad("recovery nonce length"))?,
                wrapped_vmk: r.wrapped_vmk.try_into().map_err(|_| bad("wrapped vmk length"))?,
            }),
        };
        if (flags & FLAG_RECOVERY != 0) != recovery.is_some() {
            return Err(bad("recovery flag does not match header meta"));
        }
        if flags & FLAG_PASSPHRASE_ONLY != 0 && recovery.is_none() {
            return Err(bad("passphrase-only vault without passphrase slot"));
        }
        if flags & FLAG_APP_PASSWORD != 0 && recovery.is_none() {
            return Err(bad("app-password vault without passphrase slot"));
        }
        let payload_nonce: [u8; 24] = bytes[aad_len - XNONCE_LEN..aad_len].try_into().unwrap();
        let ct_len = bytes.len() - aad_len - TAG_LEN;
        if ct_len == 0 || !ct_len.is_multiple_of(PAD_BLOCK) {
            return Err(bad("ciphertext not padded to 4 KiB"));
        }
        Ok((VaultHeader { flags, vault_id, revision, recovery, payload_nonce }, aad_len))
    }
}

/// `[u32 LE len] || data || zeros` up to a multiple of 4096.
pub fn pad_plaintext(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let len = u32::try_from(data.len()).map_err(|_| CoreError::Format("payload too large".into()))?;
    let total = (4 + data.len()).div_ceil(PAD_BLOCK) * PAD_BLOCK;
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(total, 0);
    Ok(out)
}

/// Inverse of [`pad_plaintext`]; checks padding is all zeros.
pub fn unpad_plaintext(padded: &[u8]) -> Result<&[u8]> {
    if padded.len() < 4 || !padded.len().is_multiple_of(PAD_BLOCK) {
        return Err(CoreError::Format("bad padding".into()));
    }
    let len = u32::from_le_bytes(padded[0..4].try_into().unwrap()) as usize;
    if len > padded.len() - 4 {
        return Err(CoreError::Format("bad payload length".into()));
    }
    if padded[4 + len..].iter().any(|b| *b != 0) {
        return Err(CoreError::Format("non-zero padding".into()));
    }
    Ok(&padded[4..4 + len])
}

fn cbor_encode<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    // Pre-size generously so the buffer holding secrets is not reallocated
    // (reallocation would leave unzeroized copies behind).
    let mut buf = Zeroizing::new(Vec::with_capacity(64 * 1024));
    ciborium::into_writer(value, &mut *buf).map_err(|e| CoreError::Format(format!("cbor encode: {e}")))?;
    Ok(buf)
}

/// Encrypt `payload` under the VMK with the given header (nonce taken from the header).
/// The app-password hash must be present exactly in `KeystoreAppPassword`
/// mode, and `schema_version` must match [`VaultPayload::required_schema_version`].
pub fn seal_vault(header: &VaultHeader, vmk: &[u8; KEY_LEN], payload: &VaultPayload) -> Result<Vec<u8>> {
    let mut header = header.clone();
    header.normalize_flags()?;
    if header.unlock_mode().requires_app_password() != payload.app_password.is_some() {
        return Err(CoreError::InvalidInput("app password hash does not match the unlock mode".into()));
    }
    if payload.schema_version != payload.required_schema_version() {
        return Err(CoreError::InvalidInput(format!(
            "payload schema {} is not the required one",
            payload.schema_version
        )));
    }
    let aad = header.encode()?;
    let cbor = cbor_encode(payload)?;
    let padded = pad_plaintext(&cbor)?;
    let key = crypto::derive_payload_key(vmk, &header.vault_id);
    let ct = crypto::seal(&key, &header.payload_nonce, &aad, &padded)?;
    let mut out = aad;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Parse + authenticate + decrypt a vault file.
pub fn open_vault(bytes: &[u8], vmk: &[u8; KEY_LEN]) -> Result<(VaultHeader, VaultPayload)> {
    let (header, aad_len) = VaultHeader::parse(bytes)?;
    let key = crypto::derive_payload_key(vmk, &header.vault_id);
    let padded = crypto::open(&key, &header.payload_nonce, &bytes[..aad_len], &bytes[aad_len..])?;
    let cbor = unpad_plaintext(&padded)?;
    let payload: VaultPayload =
        ciborium::from_reader(cbor).map_err(|e| CoreError::Format(format!("payload decode: {e}")))?;
    if payload.schema_version != VaultPayload::SCHEMA_VERSION
        && payload.schema_version != VaultPayload::SCHEMA_VERSION_APP_PASSWORD
    {
        return Err(CoreError::Format(format!("unsupported payload schema {}", payload.schema_version)));
    }
    Ok((header, payload))
}

// ---------------------------------------------------------------------------
// Standalone encrypted backup
// ---------------------------------------------------------------------------

pub const BACKUP_HEADER_LEN: usize = 4 + 2 + 1 + 1 + 32 + 12 + 24;

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BackupPayload {
    pub schema_version: u32,
    #[zeroize(skip)]
    pub exported_at: u64,
    pub accounts: Vec<AccountRecord>,
}

impl std::fmt::Debug for BackupPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupPayload").field("accounts", &self.accounts).finish_non_exhaustive()
    }
}

fn backup_header(salt: &[u8; 32], params: KdfParams, nonce: &[u8; 24]) -> Vec<u8> {
    let mut h = Vec::with_capacity(BACKUP_HEADER_LEN);
    h.extend_from_slice(BACKUP_MAGIC);
    h.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    h.push(CIPHER_XCHACHA20POLY1305);
    h.push(0);
    h.extend_from_slice(salt);
    h.extend_from_slice(&params.m_kib.to_le_bytes());
    h.extend_from_slice(&params.t_cost.to_le_bytes());
    h.extend_from_slice(&params.p_cost.to_le_bytes());
    h.extend_from_slice(nonce);
    h
}

/// Encrypt accounts into a standalone backup blob (Argon2id + XChaCha20-Poly1305).
pub fn seal_backup(accounts: &[AccountRecord], passphrase: &str, params: KdfParams, now: u64) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(CoreError::InvalidInput("backup passphrase must not be empty".into()));
    }
    let salt: [u8; 32] = crypto::random_array();
    let nonce: [u8; 24] = crypto::random_array();
    let key = crypto::argon2id(passphrase.as_bytes(), &salt, params)?;
    let payload = BackupPayload { schema_version: 1, exported_at: now, accounts: accounts.to_vec() };
    let cbor = cbor_encode(&payload)?;
    let padded = pad_plaintext(&cbor)?;
    let aad = backup_header(&salt, params, &nonce);
    let ct = crypto::seal(&key, &nonce, &aad, &padded)?;
    let mut out = aad;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a backup blob. Wrong passphrase or tampering => `CorruptedOrWrongKey`.
pub fn open_backup(blob: &[u8], passphrase: &str) -> Result<BackupPayload> {
    let bad = |m: &str| CoreError::Format(m.to_string());
    if blob.len() < BACKUP_HEADER_LEN + TAG_LEN {
        return Err(bad("backup too short"));
    }
    if &blob[0..4] != BACKUP_MAGIC {
        return Err(bad("not a Desktop 2FA backup"));
    }
    if u16::from_le_bytes([blob[4], blob[5]]) != FORMAT_VERSION || blob[6] != CIPHER_XCHACHA20POLY1305 {
        return Err(bad("unsupported backup version"));
    }
    let salt: [u8; 32] = blob[8..40].try_into().unwrap();
    let rd = |o: usize| u32::from_le_bytes(blob[o..o + 4].try_into().unwrap());
    let params = KdfParams { m_kib: rd(40), t_cost: rd(44), p_cost: rd(48) };
    let nonce: [u8; 24] = blob[52..76].try_into().unwrap();
    let key = crypto::argon2id(passphrase.as_bytes(), &salt, params)?;
    let padded = crypto::open(&key, &nonce, &blob[..BACKUP_HEADER_LEN], &blob[BACKUP_HEADER_LEN..])?;
    let cbor = unpad_plaintext(&padded)?;
    let payload: BackupPayload =
        ciborium::from_reader(cbor).map_err(|e| CoreError::Format(format!("backup decode: {e}")))?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HashAlgorithm, OtpType};

    const FAST: KdfParams = KdfParams { m_kib: 64, t_cost: 1, p_cost: 1 };

    fn sample_payload() -> VaultPayload {
        let mut p = VaultPayload::new(1000);
        p.accounts.push(AccountRecord {
            id: crate::model::new_uuid_v4(),
            issuer: "Example".into(),
            label: "alice@example.com".into(),
            secret: b"12345678901234567890".to_vec(),
            otp_type: OtpType::Totp,
            algorithm: HashAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            pinned: false,
            sort_order: 0,
            tags: vec!["work".into()],
            created_at: 1000,
            updated_at: 1000,
        });
        p
    }

    fn sample_header(vmk: &[u8; 32], with_recovery: bool) -> VaultHeader {
        let vault_id = crate::model::new_uuid_v4();
        let recovery = with_recovery.then(|| RecoverySlot::create(vmk, &vault_id, "pass", FAST).unwrap());
        VaultHeader { flags: FLAG_BIOMETRIC, vault_id, revision: 7, recovery, payload_nonce: crypto::random_array() }
    }

    #[test]
    fn padding_roundtrip() {
        for n in [0usize, 1, 4091, 4092, 4093, 10_000] {
            let data = vec![0xAB; n];
            let p = pad_plaintext(&data).unwrap();
            assert_eq!(p.len() % PAD_BLOCK, 0);
            assert_eq!(unpad_plaintext(&p).unwrap(), &data[..]);
        }
        assert_eq!(pad_plaintext(&[1; 4092]).unwrap().len(), 4096);
        assert_eq!(pad_plaintext(&[1; 4093]).unwrap().len(), 8192);
    }

    #[test]
    fn vault_roundtrip_layout() {
        let vmk = crypto::generate_vmk();
        let header = sample_header(&vmk, true);
        let bytes = seal_vault(&header, &vmk, &sample_payload()).unwrap();
        assert_eq!(&bytes[0..4], b"D2FA");
        assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), 1);
        assert_eq!(bytes[6], 1);
        assert_eq!(bytes[7], FLAG_BIOMETRIC | FLAG_RECOVERY);
        assert_eq!(&bytes[8..24], &header.vault_id);
        assert_eq!(u64::from_le_bytes(bytes[24..32].try_into().unwrap()), 7);
        let (h, aad_len) = VaultHeader::parse(&bytes).unwrap();
        assert_eq!((bytes.len() - aad_len - TAG_LEN) % 4096, 0);
        assert_eq!(h.payload_nonce, header.payload_nonce);
        let (h2, p) = open_vault(&bytes, &vmk).unwrap();
        assert_eq!(h2.revision, 7);
        assert!(h2.recovery.is_some());
        assert_eq!(p.accounts.len(), 1);
        assert_eq!(p.accounts[0].secret, b"12345678901234567890");
        // Wrong key fails.
        let other = crypto::generate_vmk();
        assert_eq!(open_vault(&bytes, &other).unwrap_err(), CoreError::CorruptedOrWrongKey);
        // Recovery slot unwraps the same VMK.
        let unwrapped = h2.recovery.unwrap().unwrap_vmk(&h2.vault_id, "pass").unwrap();
        assert_eq!(*unwrapped, *vmk);
    }

    /// Flip one bit in every byte of every region and assert opening fails.
    #[test]
    fn tamper_every_region() {
        let vmk = crypto::generate_vmk();
        let header = sample_header(&vmk, true);
        let bytes = seal_vault(&header, &vmk, &sample_payload()).unwrap();
        let (_, aad_len) = VaultHeader::parse(&bytes).unwrap();
        let meta_len = aad_len - FIXED_PREFIX_LEN - XNONCE_LEN;
        let regions: Vec<(&str, std::ops::Range<usize>)> = vec![
            ("MAGIC", 0..4),
            ("FORMAT_VERSION", 4..6),
            ("CIPHER_ID", 6..7),
            ("FLAGS", 7..8),
            ("VAULT_ID", 8..24),
            ("REVISION", 24..32),
            ("HEADER_META_LEN", 32..36),
            ("HEADER_META", 36..36 + meta_len),
            ("PAYLOAD_NONCE", aad_len - XNONCE_LEN..aad_len),
            ("CIPHERTEXT", aad_len..bytes.len() - TAG_LEN),
            ("TAG", bytes.len() - TAG_LEN..bytes.len()),
        ];
        for (name, range) in regions {
            // Every byte for small regions; sample the large ciphertext.
            let step = if range.len() > 64 { range.len() / 61 } else { 1 };
            for i in range.clone().step_by(step) {
                for bit in [0u8, 1, 2, 3, 7] {
                    let mut t = bytes.clone();
                    t[i] ^= 1 << bit;
                    assert!(open_vault(&t, &vmk).is_err(), "{name} byte {i} bit {bit} accepted after tamper");
                }
            }
        }
        // Truncation / extension.
        assert!(open_vault(&bytes[..bytes.len() - 1], &vmk).is_err());
        let mut ext = bytes.clone();
        ext.push(0);
        assert!(open_vault(&ext, &vmk).is_err());
        // Revision rollback attempt: rewriting REVISION without the key must fail.
        let mut rb = bytes.clone();
        rb[24..32].copy_from_slice(&6u64.to_le_bytes());
        assert_eq!(open_vault(&rb, &vmk).unwrap_err(), CoreError::CorruptedOrWrongKey);
    }

    fn header_with_flags(vmk: &[u8; 32], flags: u8, with_recovery: bool) -> VaultHeader {
        let mut h = sample_header(vmk, with_recovery);
        h.flags = flags;
        h
    }

    #[test]
    fn no_prompt_flag_roundtrip_and_tamper() {
        let vmk = crypto::generate_vmk();
        for with_recovery in [false, true] {
            let header = header_with_flags(&vmk, FLAG_NO_PROMPT, with_recovery);
            let bytes = seal_vault(&header, &vmk, &sample_payload()).unwrap();
            let expected = FLAG_NO_PROMPT | if with_recovery { FLAG_RECOVERY } else { 0 };
            assert_eq!(bytes[7], expected);
            let (h, p) = open_vault(&bytes, &vmk).unwrap();
            assert_eq!(h.unlock_mode(), UnlockMode::KeystoreNoPrompt);
            assert!(!h.biometric());
            assert!(!h.unlock_mode().authenticates_user() && h.unlock_mode().uses_keystore());
            assert_eq!(p.accounts.len(), 1);
            // Readable unauthenticated (while locked) ...
            assert_eq!(VaultHeader::parse(&bytes).unwrap().0.unlock_mode(), UnlockMode::KeystoreNoPrompt);
            // ... but covered by the AEAD: clearing the bit (downgrade to "prompt")
            // or setting it on a prompting vault both fail authentication.
            let mut t = bytes.clone();
            t[7] &= !FLAG_NO_PROMPT;
            assert_eq!(VaultHeader::parse(&t).unwrap().0.unlock_mode(), UnlockMode::Keystore);
            assert_eq!(open_vault(&t, &vmk).unwrap_err(), CoreError::CorruptedOrWrongKey);
        }
        let prompting = seal_vault(&header_with_flags(&vmk, 0, false), &vmk, &sample_payload()).unwrap();
        let mut t = prompting.clone();
        t[7] |= FLAG_NO_PROMPT;
        assert_eq!(VaultHeader::parse(&t).unwrap().0.unlock_mode(), UnlockMode::KeystoreNoPrompt);
        assert_eq!(open_vault(&t, &vmk).unwrap_err(), CoreError::CorruptedOrWrongKey);
    }

    #[test]
    fn inconsistent_mode_flags_rejected() {
        let vmk = crypto::generate_vmk();
        // Writer side.
        for flags in [FLAG_NO_PROMPT | FLAG_BIOMETRIC, FLAG_NO_PROMPT | FLAG_PASSPHRASE_ONLY] {
            let h = header_with_flags(&vmk, flags, true);
            assert!(matches!(seal_vault(&h, &vmk, &sample_payload()), Err(CoreError::InvalidInput(_))), "{flags:#b}");
        }
        assert!(VaultHeader::mode_flags(UnlockMode::KeystoreNoPrompt, true).is_err());
        assert!(VaultHeader::mode_flags(UnlockMode::PassphraseOnly, true).is_err());
        assert_eq!(VaultHeader::mode_flags(UnlockMode::KeystoreNoPrompt, false).unwrap(), FLAG_NO_PROMPT);
        assert_eq!(VaultHeader::mode_flags(UnlockMode::Keystore, true).unwrap(), FLAG_BIOMETRIC);
        // Reader side: a crafted header is refused before any decryption.
        let good = seal_vault(&header_with_flags(&vmk, 0, true), &vmk, &sample_payload()).unwrap();
        for extra in [
            FLAG_NO_PROMPT | FLAG_BIOMETRIC,
            FLAG_NO_PROMPT | FLAG_PASSPHRASE_ONLY,
            FLAG_APP_PASSWORD | FLAG_BIOMETRIC,
            FLAG_APP_PASSWORD | FLAG_NO_PROMPT,
            FLAG_APP_PASSWORD | FLAG_PASSPHRASE_ONLY,
            0b10_0000,
            0b1000_0000,
        ] {
            let mut t = good.clone();
            t[7] |= extra;
            assert!(matches!(VaultHeader::parse(&t), Err(CoreError::Format(_))), "{extra:#b}");
        }
        // App-password flag without a passphrase slot.
        let no_slot = seal_vault(&header_with_flags(&vmk, 0, false), &vmk, &sample_payload()).unwrap();
        let mut t = no_slot.clone();
        t[7] |= FLAG_APP_PASSWORD;
        assert!(matches!(VaultHeader::parse(&t), Err(CoreError::Format(_))));
        // Writer side for the app-password flag.
        let mut p = sample_payload();
        p.app_password = Some(crate::AppPasswordHash::create("1234", FAST).unwrap());
        p.schema_version = 2;
        for flags in [FLAG_APP_PASSWORD | FLAG_BIOMETRIC, FLAG_APP_PASSWORD | FLAG_NO_PROMPT] {
            assert!(seal_vault(&header_with_flags(&vmk, flags, true), &vmk, &p).is_err(), "{flags:#b}");
        }
        assert_eq!(
            seal_vault(&header_with_flags(&vmk, FLAG_APP_PASSWORD, false), &vmk, &p).unwrap_err(),
            CoreError::PassphraseSlotRequired
        );
        assert!(VaultHeader::mode_flags(UnlockMode::KeystoreAppPassword, true).is_err());
        assert_eq!(VaultHeader::mode_flags(UnlockMode::KeystoreAppPassword, false).unwrap(), FLAG_APP_PASSWORD);
    }

    #[test]
    fn app_password_flag_roundtrip_tamper_and_payload_consistency() {
        let vmk = crypto::generate_vmk();
        let mut p = sample_payload();
        p.app_password = Some(crate::AppPasswordHash::create("1234", FAST).unwrap());
        // Hash and mode must agree; schema must be 2 with the field.
        assert!(seal_vault(&header_with_flags(&vmk, 0, true), &vmk, &p).is_err(), "hash outside app-password mode");
        assert!(seal_vault(&header_with_flags(&vmk, FLAG_APP_PASSWORD, true), &vmk, &p).is_err(), "schema 1");
        assert!(
            seal_vault(&header_with_flags(&vmk, FLAG_APP_PASSWORD, true), &vmk, &sample_payload()).is_err(),
            "app-password mode without hash"
        );
        p.schema_version = VaultPayload::SCHEMA_VERSION_APP_PASSWORD;
        let bytes = seal_vault(&header_with_flags(&vmk, FLAG_APP_PASSWORD, true), &vmk, &p).unwrap();
        assert_eq!(bytes[7], FLAG_APP_PASSWORD | FLAG_RECOVERY);
        let (h, back) = open_vault(&bytes, &vmk).unwrap();
        assert_eq!(h.unlock_mode(), UnlockMode::KeystoreAppPassword);
        assert!(h.unlock_mode().uses_keystore());
        assert!(!h.unlock_mode().authenticates_user() && h.unlock_mode().requires_app_password());
        back.app_password.as_ref().unwrap().verify("1234").unwrap();
        // Readable while locked, covered by the AEAD both ways.
        assert_eq!(VaultHeader::parse(&bytes).unwrap().0.unlock_mode(), UnlockMode::KeystoreAppPassword);
        let mut t = bytes.clone();
        t[7] &= !FLAG_APP_PASSWORD;
        assert_eq!(VaultHeader::parse(&t).unwrap().0.unlock_mode(), UnlockMode::Keystore);
        assert_eq!(open_vault(&t, &vmk).unwrap_err(), CoreError::CorruptedOrWrongKey);
        let mut t = bytes.clone();
        t[7] = (t[7] & !FLAG_APP_PASSWORD) | FLAG_NO_PROMPT;
        assert_eq!(open_vault(&t, &vmk).unwrap_err(), CoreError::CorruptedOrWrongKey);
        let plain = seal_vault(&header_with_flags(&vmk, 0, true), &vmk, &sample_payload()).unwrap();
        let mut t = plain.clone();
        t[7] |= FLAG_APP_PASSWORD;
        assert_eq!(open_vault(&t, &vmk).unwrap_err(), CoreError::CorruptedOrWrongKey);
        // Payloads without the field (schema 1) still open; unknown schemas do not.
        let (_, p1) = open_vault(&plain, &vmk).unwrap();
        assert!(p1.app_password.is_none() && p1.schema_version == 1);
    }

    #[test]
    fn backup_roundtrip_and_wrong_pass() {
        let p = sample_payload();
        let blob = seal_backup(&p.accounts, "correct horse", FAST, 5).unwrap();
        assert_eq!(&blob[0..4], b"D2FB");
        let back = open_backup(&blob, "correct horse").unwrap();
        assert_eq!(back.accounts.len(), 1);
        assert_eq!(back.accounts[0].secret, p.accounts[0].secret);
        assert_eq!(open_backup(&blob, "wrong").unwrap_err(), CoreError::CorruptedOrWrongKey);
        let mut t = blob.clone();
        t[10] ^= 1; // salt
        assert!(open_backup(&t, "correct horse").is_err());
        let mut t = blob.clone();
        let n = t.len();
        t[n - 1] ^= 1;
        assert!(open_backup(&t, "correct horse").is_err());
    }
}
