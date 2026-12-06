//! Vault session: lock/unlock state machine, CRUD, search, staged import,
//! backup merge and persistence.
//!
//! The VMK always comes from the caller. Slow operations (Argon2id) are
//! exposed as free functions so callers can run them without holding a lock
//! on the session.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::app_password::AppPasswordHash;
use crate::crypto::{self, Key32};
use crate::error::{CoreError, Result};
use crate::format::{self, RecoverySlot, UnlockMode, VaultHeader, MODE_FLAGS};
use crate::model::{
    self, AccountMeta, AccountRecord, HashAlgorithm, ImportedAccount, OtpType, VaultPayload, VaultSettings,
};
use crate::{otp, storage, unix_now, uri};

/// Seconds before the end of a TOTP window at which `next_code` is provided.
pub const NEXT_CODE_THRESHOLD_SECS: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultState {
    Uninitialized,
    Locked,
    Unlocked,
}

/// A rendered code for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeEntry {
    pub meta: AccountMeta,
    pub code: String,
    /// Seconds left in the current window (0 for HOTP).
    pub remaining_secs: u32,
    /// Code of the next window when `remaining_secs <= 5` (TOTP/Steam only).
    pub next_code: Option<String>,
}

/// Metadata of a staged import entry (no secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportCandidate {
    pub index: u32,
    pub issuer: String,
    pub label: String,
    pub otp_type: OtpType,
    pub algorithm: HashAlgorithm,
    pub digits: u8,
    pub period: u32,
    pub counter: u64,
    pub duplicate: bool,
}

/// Partial update of an account's metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountPatch {
    pub issuer: Option<String>,
    pub label: Option<String>,
    pub pinned: Option<bool>,
    pub sort_order: Option<i32>,
    pub tags: Option<Vec<String>>,
}

struct Unlocked {
    vmk: Key32,
    /// Header of the last file we wrote/read (revision, recovery, flags).
    header: VaultHeader,
    payload: VaultPayload,
    staged: Vec<ImportedAccount>,
    last_activity: u64,
}

pub struct VaultSession {
    path: PathBuf,
    unlocked: Option<Unlocked>,
}

/// Read and parse the header of the vault at `path` (unauthenticated).
pub fn read_header(path: &Path) -> Result<VaultHeader> {
    let bytes = storage::read_optional(path)?.ok_or(CoreError::NotInitialized)?;
    Ok(VaultHeader::parse(&bytes)?.0)
}

/// Unwrap the VMK from the recovery slot of the vault at `path` (slow: Argon2id).
/// The returned key is not yet verified against the payload; `VaultSession::unlock` does that.
pub fn recover_vmk(path: &Path, passphrase: &str) -> Result<(VaultHeader, Key32)> {
    let header = read_header(path)?;
    let slot = header.recovery.as_ref().ok_or(CoreError::NoRecovery)?;
    let vmk = slot.unwrap_vmk(&header.vault_id, passphrase)?;
    Ok((header, vmk))
}

fn no_hdr(_: &mut VaultHeader) -> Result<()> {
    Ok(())
}

fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    tags.into_iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty() && seen.insert(t.to_lowercase())).collect()
}

fn is_duplicate(existing: &[AccountRecord], otp_type: OtpType, secret: &[u8]) -> Option<usize> {
    existing.iter().position(|a| a.otp_type == otp_type && crypto::ct_eq(&a.secret, secret))
}

fn sort_key(a: &AccountRecord) -> (bool, i32, u64, String) {
    (!a.pinned, a.sort_order, a.created_at, a.issuer.to_lowercase())
}

impl VaultSession {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), unlocked: None }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file_exists(&self) -> bool {
        self.path.exists()
    }

    pub fn state(&self) -> VaultState {
        if self.unlocked.is_some() {
            VaultState::Unlocked
        } else if self.file_exists() {
            VaultState::Locked
        } else {
            VaultState::Uninitialized
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    fn u(&self) -> Result<&Unlocked> {
        self.unlocked.as_ref().ok_or(CoreError::Locked)
    }

    fn u_mut(&mut self) -> Result<&mut Unlocked> {
        self.unlocked.as_mut().ok_or(CoreError::Locked)
    }

    /// Header of the vault: in-memory if unlocked, else parsed from disk.
    pub fn header(&self) -> Result<VaultHeader> {
        match &self.unlocked {
            Some(u) => Ok(u.header.clone()),
            None => read_header(&self.path),
        }
    }

    pub fn vault_id(&self) -> Result<[u8; 16]> {
        Ok(self.header()?.vault_id)
    }

    pub fn unlock_mode(&self) -> Result<UnlockMode> {
        Ok(self.header()?.unlock_mode())
    }

    /// Whether a vault passphrase slot exists (the header's "recovery" slot).
    pub fn has_recovery(&self) -> Result<bool> {
        Ok(self.header()?.recovery.is_some())
    }

    /// Copy of the app-password hash of the unlocked vault (None outside
    /// `KeystoreAppPassword` mode).
    pub fn app_password_hash(&self) -> Result<Option<AppPasswordHash>> {
        Ok(self.u()?.payload.app_password.clone())
    }

    pub fn revision(&self) -> Result<u64> {
        Ok(self.header()?.revision)
    }

    /// Create a new vault file and unlock it. The passphrase slot is
    /// mandatory; build it with [`RecoverySlot::create`] (outside any lock, it
    /// is slow). `app_password` is required exactly for `KeystoreAppPassword`.
    pub fn create(
        &mut self,
        vmk: Key32,
        vault_id: [u8; 16],
        mode: UnlockMode,
        biometric: bool,
        passphrase_slot: RecoverySlot,
        app_password: Option<AppPasswordHash>,
    ) -> Result<()> {
        if self.file_exists() {
            return Err(CoreError::AlreadyInitialized);
        }
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                return Err(CoreError::Io(format!("directory {} does not exist", parent.display())));
            }
        }
        let flags = VaultHeader::mode_flags(mode, biometric)?;
        if mode.requires_app_password() != app_password.is_some() {
            return Err(CoreError::InvalidInput("an app password is required exactly in app-password mode".into()));
        }
        let now = unix_now();
        let mut payload = VaultPayload::new(now);
        payload.app_password = app_password;
        payload.schema_version = payload.required_schema_version();
        let recovery = Some(passphrase_slot);
        let mut header = VaultHeader { flags, vault_id, revision: 1, recovery, payload_nonce: crypto::random_array() };
        header.normalize_flags()?;
        let bytes = format::seal_vault(&header, &vmk, &payload)?;
        storage::atomic_write(&self.path, &bytes, None)?;
        self.unlocked = Some(Unlocked { vmk, header, payload, staged: Vec::new(), last_activity: now });
        Ok(())
    }

    /// Decrypt the vault with `vmk` and enter the Unlocked state.
    pub fn unlock(&mut self, vmk: Key32) -> Result<()> {
        self.unlock_with_check(vmk, |_, _| Ok(()))
    }

    /// Decrypt the vault with `vmk`, run `check` on the authenticated header
    /// and payload, and enter the Unlocked state only if it passes (otherwise
    /// the decrypted data is dropped and zeroized; the state is unchanged).
    pub fn unlock_with_check(
        &mut self,
        vmk: Key32,
        check: impl FnOnce(&VaultHeader, &VaultPayload) -> Result<()>,
    ) -> Result<()> {
        let bytes = storage::read_optional(&self.path)?.ok_or(CoreError::NotInitialized)?;
        let (header, payload) = format::open_vault(&bytes, &vmk)?;
        check(&header, &payload)?;
        self.unlocked = Some(Unlocked { vmk, header, payload, staged: Vec::new(), last_activity: unix_now() });
        Ok(())
    }

    /// Drop (and zeroize) VMK, payload and staged imports.
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    /// Constant-time comparison of a candidate key with the in-memory VMK.
    pub fn vmk_matches(&self, candidate: &[u8]) -> Result<bool> {
        Ok(crypto::ct_eq(&self.u()?.vmk[..], candidate))
    }

    /// Copy of the VMK (for building a recovery slot outside the lock).
    pub fn vmk_copy(&self) -> Result<Key32> {
        Ok(self.u()?.vmk.clone())
    }

    // ----- activity / auto-lock ------------------------------------------------

    pub fn touch(&mut self, now: u64) {
        if let Some(u) = self.unlocked.as_mut() {
            u.last_activity = u.last_activity.max(now);
        }
    }

    /// Lock if `auto_lock_secs` of inactivity elapsed. Returns true if it locked.
    pub fn lock_if_idle(&mut self, now: u64) -> bool {
        let due = match &self.unlocked {
            Some(u) => {
                let secs = u64::from(u.payload.settings.auto_lock_secs);
                secs > 0 && now >= u.last_activity.saturating_add(secs)
            }
            None => false,
        };
        if due {
            self.lock();
        }
        due
    }

    // ----- reading ---------------------------------------------------------------

    fn sorted(&self) -> Result<Vec<&AccountRecord>> {
        let mut v: Vec<&AccountRecord> = self.u()?.payload.accounts.iter().collect();
        v.sort_by_key(|a| sort_key(a));
        Ok(v)
    }

    pub fn accounts(&self) -> Result<Vec<AccountMeta>> {
        Ok(self.sorted()?.into_iter().map(AccountRecord::meta).collect())
    }

    pub fn account(&self, id: &[u8; 16]) -> Result<AccountMeta> {
        Ok(self.find(id)?.meta())
    }

    fn find(&self, id: &[u8; 16]) -> Result<&AccountRecord> {
        self.u()?.payload.accounts.iter().find(|a| &a.id == id).ok_or(CoreError::NotFound)
    }

    /// Rendered codes, sorted, filtered by a case-insensitive query over
    /// issuer/label/tags. Pure in-memory: never touches disk.
    pub fn codes(&self, now: u64, query: Option<&str>) -> Result<Vec<CodeEntry>> {
        let q = query.map(|q| q.trim().to_lowercase()).unwrap_or_default();
        Ok(self.sorted()?.into_iter().filter(|a| a.matches(&q)).map(|a| Self::render(a, now)).collect())
    }

    fn render(a: &AccountRecord, now: u64) -> CodeEntry {
        let params = a.params();
        let code = otp::generate(&params, &a.secret, now, 0);
        let (remaining_secs, next_code) = match a.otp_type {
            OtpType::Hotp => (0, None),
            OtpType::Totp | OtpType::Steam => {
                let r = otp::remaining_secs(now, a.period);
                let next = (r <= NEXT_CODE_THRESHOLD_SECS).then(|| otp::generate(&params, &a.secret, now, 1));
                (r, next)
            }
        };
        CodeEntry { meta: a.meta(), code, remaining_secs, next_code }
    }

    /// Current code of one account (TOTP/Steam at `now`, HOTP at its counter).
    pub fn code_for(&self, id: &[u8; 16], now: u64) -> Result<Zeroizing<String>> {
        let a = self.find(id)?;
        Ok(Zeroizing::new(otp::generate(&a.params(), &a.secret, now, 0)))
    }

    pub fn settings(&self) -> Result<VaultSettings> {
        Ok(self.u()?.payload.settings.clone())
    }

    /// Raw otpauth:// URI (contains the secret). Callers must re-authenticate first.
    pub fn export_uri(&self, id: &[u8; 16]) -> Result<Zeroizing<String>> {
        Ok(uri::to_otpauth(self.find(id)?))
    }

    /// Clone of all records for an encrypted backup (clones zeroize on drop).
    pub fn accounts_for_backup(&self) -> Result<Vec<AccountRecord>> {
        let mut v = self.u()?.payload.accounts.clone();
        v.sort_by_key(sort_key);
        Ok(v)
    }

    /// Convenience: build an encrypted backup blob (slow: Argon2id).
    pub fn export_backup(&self, passphrase: &str, params: crypto::KdfParams) -> Result<Vec<u8>> {
        format::seal_backup(&self.accounts_for_backup()?, passphrase, params, unix_now())
    }

    // ----- persistence -------------------------------------------------------------

    /// Apply `f` to a copy of the payload, persist it, and only then commit it
    /// in memory (rollback on any error).
    fn mutate<R>(
        &mut self,
        hdr: impl FnOnce(&mut VaultHeader) -> Result<()>,
        f: impl FnOnce(&mut VaultPayload) -> Result<R>,
    ) -> Result<R> {
        let path = self.path.clone();
        let u = self.u_mut()?;
        let mut payload = u.payload.clone();
        let r = f(&mut payload)?;
        let now = unix_now();
        payload.updated_at = now;
        payload.schema_version = payload.required_schema_version();

        // Verify the file currently on disk is the one we loaded before
        // replacing it, and keep it as `.bak`.
        let previous = match storage::read_optional(&path)? {
            None => return Err(CoreError::Io("vault file disappeared".into())),
            Some(bytes) => match format::open_vault(&bytes, &u.vmk) {
                Ok((h, _)) => {
                    if h.vault_id != u.header.vault_id || h.revision != u.header.revision {
                        return Err(CoreError::Conflict { expected: u.header.revision, found: h.revision });
                    }
                    Some(bytes)
                }
                Err(CoreError::CorruptedOrWrongKey) | Err(CoreError::Format(_)) => {
                    match VaultHeader::parse(&bytes) {
                        Ok((h, _)) if h.vault_id != u.header.vault_id => {
                            return Err(CoreError::Conflict { expected: u.header.revision, found: h.revision })
                        }
                        // Corrupted copy of our vault: overwrite it, but keep the old `.bak`.
                        _ => None,
                    }
                }
                Err(e) => return Err(e),
            },
        };

        let mut header = u.header.clone();
        hdr(&mut header)?;
        header.normalize_flags()?;
        header.revision = header.revision.checked_add(1).ok_or(CoreError::Format("revision overflow".into()))?;
        header.payload_nonce = crypto::random_array();
        let bytes = format::seal_vault(&header, &u.vmk, &payload)?;
        storage::atomic_write(&path, &bytes, previous.as_deref())?;
        u.header = header;
        u.payload = payload;
        u.last_activity = u.last_activity.max(now);
        Ok(r)
    }

    fn record_from(a: &ImportedAccount, sort_order: i32, now: u64) -> AccountRecord {
        AccountRecord {
            id: model::new_uuid_v4(),
            issuer: a.issuer.trim().to_string(),
            label: a.label.trim().to_string(),
            secret: a.secret.to_vec(),
            otp_type: a.params.otp_type,
            algorithm: a.params.algorithm,
            digits: a.params.digits,
            period: a.params.period,
            counter: a.params.counter,
            pinned: false,
            sort_order,
            tags: normalize_tags(a.tags.clone()),
            created_at: now,
            updated_at: now,
        }
    }

    fn validate_new(a: &ImportedAccount) -> Result<ImportedAccount> {
        let mut a = a.clone();
        otp::validate_params(&mut a.params)?;
        if a.secret.is_empty() {
            return Err(CoreError::InvalidInput("empty secret".into()));
        }
        Ok(a)
    }

    fn next_sort_order(p: &VaultPayload) -> i32 {
        p.accounts.iter().map(|a| a.sort_order).max().map_or(0, |m| m.saturating_add(1))
    }

    /// Add one account; error on duplicate.
    pub fn add_account(&mut self, acct: &ImportedAccount) -> Result<AccountMeta> {
        let acct = Self::validate_new(acct)?;
        self.mutate(no_hdr, |p| {
            if let Some(i) = is_duplicate(&p.accounts, acct.params.otp_type, &acct.secret) {
                return Err(CoreError::DuplicateAccount {
                    issuer: p.accounts[i].issuer.clone(),
                    label: p.accounts[i].label.clone(),
                });
            }
            let rec = Self::record_from(&acct, Self::next_sort_order(p), unix_now());
            let meta = rec.meta();
            p.accounts.push(rec);
            Ok(meta)
        })
    }

    /// Add several accounts, skipping duplicates (against the vault and within
    /// the batch). Returns (added, skipped duplicates as (issuer, label)).
    /// Persists once.
    #[allow(clippy::type_complexity)]
    pub fn add_accounts(&mut self, accts: &[ImportedAccount]) -> Result<(Vec<AccountMeta>, Vec<(String, String)>)> {
        let accts = accts.iter().map(Self::validate_new).collect::<Result<Vec<_>>>()?;
        self.mutate(no_hdr, |p| {
            let now = unix_now();
            let mut added = Vec::new();
            let mut skipped = Vec::new();
            for a in &accts {
                if is_duplicate(&p.accounts, a.params.otp_type, &a.secret).is_some() {
                    skipped.push((a.issuer.clone(), a.label.clone()));
                    continue;
                }
                let rec = Self::record_from(a, Self::next_sort_order(p), now);
                added.push(rec.meta());
                p.accounts.push(rec);
            }
            if added.is_empty() {
                // Nothing to write; abort the mutation without bumping the revision.
                return Err(match skipped.first() {
                    Some((issuer, label)) => {
                        CoreError::DuplicateAccount { issuer: issuer.clone(), label: label.clone() }
                    }
                    None => CoreError::InvalidInput("no accounts to add".into()),
                });
            }
            Ok((added, skipped))
        })
    }

    pub fn update_account(&mut self, id: &[u8; 16], patch: AccountPatch) -> Result<AccountMeta> {
        self.mutate(no_hdr, |p| {
            let a = p.accounts.iter_mut().find(|a| &a.id == id).ok_or(CoreError::NotFound)?;
            if let Some(i) = patch.issuer {
                a.issuer = i.trim().to_string();
            }
            if let Some(l) = patch.label {
                a.label = l.trim().to_string();
            }
            if let Some(pin) = patch.pinned {
                a.pinned = pin;
            }
            if let Some(s) = patch.sort_order {
                a.sort_order = s;
            }
            if let Some(t) = patch.tags {
                a.tags = normalize_tags(t);
            }
            a.updated_at = unix_now();
            Ok(a.meta())
        })
    }

    pub fn delete_account(&mut self, id: &[u8; 16]) -> Result<()> {
        self.mutate(no_hdr, |p| {
            let i = p.accounts.iter().position(|a| &a.id == id).ok_or(CoreError::NotFound)?;
            p.accounts.remove(i);
            Ok(())
        })
    }

    /// Assign `sort_order` = position in `ordered`; accounts not listed keep
    /// their relative order after the listed ones.
    pub fn reorder(&mut self, ordered: &[[u8; 16]]) -> Result<()> {
        self.mutate(no_hdr, |p| {
            let mut seen = HashSet::new();
            for id in ordered {
                if !seen.insert(*id) {
                    return Err(CoreError::InvalidInput("duplicate id in ordering".into()));
                }
                if !p.accounts.iter().any(|a| &a.id == id) {
                    return Err(CoreError::NotFound);
                }
            }
            let mut rest: Vec<usize> = (0..p.accounts.len()).filter(|i| !seen.contains(&p.accounts[*i].id)).collect();
            rest.sort_by_key(|i| (p.accounts[*i].sort_order, p.accounts[*i].created_at));
            for (pos, id) in ordered.iter().enumerate() {
                let a = p.accounts.iter_mut().find(|a| &a.id == id).unwrap();
                a.sort_order = pos as i32;
            }
            let base = ordered.len() as i32;
            for (k, i) in rest.into_iter().enumerate() {
                p.accounts[i].sort_order = base + k as i32;
            }
            Ok(())
        })
    }

    pub fn update_settings(&mut self, settings: VaultSettings) -> Result<()> {
        self.mutate(no_hdr, |p| {
            p.settings = settings;
            Ok(())
        })
    }

    /// Install or replace the vault passphrase slot. There is no way to remove
    /// it: the vault passphrase is mandatory.
    pub fn set_passphrase_slot(&mut self, slot: RecoverySlot) -> Result<()> {
        // The slot must wrap this vault's VMK bound to this vault id (built via
        // `RecoverySlot::create(vmk_copy(), vault_id(), ..)`); that cannot be
        // checked without the passphrase, so only the KDF params are validated.
        slot.kdf_params().validate()?;
        self.mutate(
            |h| {
                h.recovery = Some(slot);
                Ok(())
            },
            |_| Ok(()),
        )
    }

    /// Switch unlock mode (persisted in the authenticated header flags).
    /// `biometric` is only valid with `Keystore`. For `KeystoreAppPassword`,
    /// `app_password` replaces the hash (required unless one already exists);
    /// for every other mode it must be None and any stored hash is removed.
    /// PassphraseOnly / KeystoreAppPassword require a passphrase slot. The
    /// caller is responsible for the OS keystore side (store the VMK *before*
    /// switching to a keystore mode, delete it *after* switching to
    /// PassphraseOnly) and for verifying whoever asks for the change.
    pub fn set_unlock_mode(
        &mut self,
        mode: UnlockMode,
        biometric: bool,
        app_password: Option<AppPasswordHash>,
    ) -> Result<()> {
        let mode_flags = VaultHeader::mode_flags(mode, biometric)?;
        if app_password.is_some() && !mode.requires_app_password() {
            return Err(CoreError::InvalidInput("app password given for a mode without one".into()));
        }
        self.mutate(
            |h| {
                h.flags = (h.flags & !MODE_FLAGS) | mode_flags;
                Ok(())
            },
            |p| {
                if mode.requires_app_password() {
                    if let Some(a) = app_password {
                        p.app_password = Some(a);
                    } else if p.app_password.is_none() {
                        return Err(CoreError::AppPasswordRequired);
                    }
                } else {
                    p.app_password = None;
                }
                Ok(())
            },
        )
    }

    /// HOTP: return the code for the current counter and persist counter+1
    /// (counter is advanced before the code is handed out). TOTP/Steam: just
    /// the current code.
    pub fn take_code(&mut self, id: &[u8; 16], now: u64) -> Result<Zeroizing<String>> {
        let a = self.find(id)?;
        if a.otp_type != OtpType::Hotp {
            let code = Zeroizing::new(otp::generate(&a.params(), &a.secret, now, 0));
            self.touch(now);
            return Ok(code);
        }
        self.mutate(no_hdr, |p| {
            let a = p.accounts.iter_mut().find(|a| &a.id == id).ok_or(CoreError::NotFound)?;
            let code = Zeroizing::new(otp::hotp(a.algorithm, &a.secret, a.counter, a.digits));
            a.counter = a.counter.checked_add(1).ok_or(CoreError::InvalidInput("HOTP counter overflow".into()))?;
            a.updated_at = unix_now();
            Ok(code)
        })
    }

    /// Merge records from a decrypted backup, skipping duplicates. New ids are
    /// assigned on id collision. Returns the number added.
    pub fn merge_backup(&mut self, records: &[AccountRecord]) -> Result<u32> {
        let mut added = 0u32;
        let res = self.mutate(no_hdr, |p| {
            let mut next = Self::next_sort_order(p);
            for r in records {
                if r.secret.is_empty() || is_duplicate(&p.accounts, r.otp_type, &r.secret).is_some() {
                    continue;
                }
                let mut rec = r.clone();
                let mut params = rec.params();
                otp::validate_params(&mut params)?;
                if p.accounts.iter().any(|a| a.id == rec.id) {
                    rec.id = model::new_uuid_v4();
                }
                rec.sort_order = next;
                next = next.saturating_add(1);
                p.accounts.push(rec);
                added += 1;
            }
            if added == 0 {
                return Err(CoreError::InvalidInput("nothing new".into()));
            }
            Ok(())
        });
        match res {
            Ok(()) => Ok(added),
            Err(CoreError::InvalidInput(m)) if m == "nothing new" => Ok(0),
            Err(e) => Err(e),
        }
    }

    // ----- staged import --------------------------------------------------------

    /// Keep parsed accounts in memory (zeroized on lock/cancel/commit) and
    /// return their metadata with duplicate flags.
    pub fn stage_import(&mut self, accts: Vec<ImportedAccount>) -> Result<Vec<ImportCandidate>> {
        let u = self.u_mut()?;
        u.staged.clear();
        let mut out = Vec::with_capacity(accts.len());
        for (i, a) in accts.iter().enumerate() {
            let dup_vault = is_duplicate(&u.payload.accounts, a.params.otp_type, &a.secret).is_some();
            let dup_batch = accts[..i]
                .iter()
                .any(|b| b.params.otp_type == a.params.otp_type && crypto::ct_eq(&b.secret, &a.secret));
            out.push(ImportCandidate {
                index: i as u32,
                issuer: a.issuer.clone(),
                label: a.label.clone(),
                otp_type: a.params.otp_type,
                algorithm: a.params.algorithm,
                digits: a.params.digits,
                period: a.params.period,
                counter: a.params.counter,
                duplicate: dup_vault || dup_batch,
            });
        }
        u.staged = accts;
        Ok(out)
    }

    pub fn has_staged_import(&self) -> bool {
        self.unlocked.as_ref().is_some_and(|u| !u.staged.is_empty())
    }

    /// Add the selected staged entries (duplicates skipped). Clears the stage
    /// on success. Returns the number added.
    pub fn commit_import(&mut self, indices: &[u32]) -> Result<u32> {
        let u = self.u()?;
        if u.staged.is_empty() {
            return Err(CoreError::InvalidInput("no staged import".into()));
        }
        let mut chosen = Vec::new();
        let mut seen = HashSet::new();
        for &i in indices {
            let a = u
                .staged
                .get(i as usize)
                .ok_or_else(|| CoreError::InvalidInput(format!("import index {i} out of range")))?;
            if seen.insert(i) {
                chosen.push(a.clone());
            }
        }
        let added = if chosen.is_empty() {
            0
        } else {
            match self.add_accounts(&chosen) {
                Ok((added, _)) => added.len() as u32,
                Err(CoreError::DuplicateAccount { .. }) => 0,
                Err(e) => return Err(e),
            }
        };
        self.cancel_import();
        Ok(added)
    }

    pub fn cancel_import(&mut self) {
        if let Some(u) = self.unlocked.as_mut() {
            u.staged.clear(); // ImportedAccount secrets are Zeroizing
        }
    }

    // ----- reset --------------------------------------------------------------------

    /// Lock and delete the vault file and its `.bak`.
    pub fn destroy(&mut self) -> Result<()> {
        self.lock();
        storage::remove_if_exists(&self.path)?;
        storage::remove_if_exists(&storage::backup_path(&self.path))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;
    use crate::format::{FLAG_APP_PASSWORD, FLAG_BIOMETRIC, FLAG_NO_PROMPT, FLAG_PASSPHRASE_ONLY, FLAG_RECOVERY};
    use crate::model::OtpParams;

    const FAST: KdfParams = KdfParams { m_kib: 64, t_cost: 1, p_cost: 1 };

    fn acct(issuer: &str, label: &str, secret: &[u8], params: OtpParams) -> ImportedAccount {
        ImportedAccount {
            issuer: issuer.into(),
            label: label.into(),
            secret: Zeroizing::new(secret.to_vec()),
            params,
            tags: vec![],
        }
    }

    fn new_vault(dir: &Path, recovery: Option<&str>) -> (VaultSession, Key32) {
        let path = dir.join("vault.d2fa");
        let mut s = VaultSession::new(&path);
        assert_eq!(s.state(), VaultState::Uninitialized);
        let vmk = crypto::generate_vmk();
        let id = model::new_uuid_v4();
        let slot = RecoverySlot::create(&vmk, &id, recovery.unwrap_or("vault pass"), FAST).unwrap();
        s.create(vmk.clone(), id, UnlockMode::Keystore, true, slot, None).unwrap();
        (s, vmk)
    }

    fn slot(vmk: &Key32, id: &[u8; 16], p: &str) -> RecoverySlot {
        RecoverySlot::create(vmk, id, p, FAST).unwrap()
    }

    fn app_pw(p: &str) -> AppPasswordHash {
        AppPasswordHash::create(p, FAST).unwrap()
    }

    #[test]
    fn lifecycle_crud_search_persist() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, vmk) = new_vault(dir.path(), None);
        assert_eq!(s.state(), VaultState::Unlocked);
        assert_eq!(s.revision().unwrap(), 1);

        let g = s.add_account(&acct("GitHub", "alice", b"12345678901234567890", OtpParams::default())).unwrap();
        let mut tagged = acct("Bank", "acct", b"abcdefghij", OtpParams::default());
        tagged.tags = vec!["Finance".into(), " finance ".into(), "".into()];
        let b = s.add_account(&tagged).unwrap();
        assert_eq!(b.tags, vec!["Finance".to_string()]);
        assert_eq!(s.revision().unwrap(), 3);

        // Duplicate detection (same secret + type).
        let e = s.add_account(&acct("Other", "x", b"12345678901234567890", OtpParams::default())).unwrap_err();
        assert!(matches!(e, CoreError::DuplicateAccount { ref issuer, .. } if issuer == "GitHub"));
        assert_eq!(s.revision().unwrap(), 3, "failed mutation must not bump revision");

        // Codes & search.
        let codes = s.codes(59, None).unwrap();
        assert_eq!(codes.len(), 2);
        assert_eq!(codes[0].code, "287082"); // RFC 6238 SHA1 t=59 truncated to 6 digits
        assert_eq!(codes[0].remaining_secs, 1);
        assert!(codes[0].next_code.is_some());
        assert!(s.codes(40, None).unwrap()[0].next_code.is_none());
        assert_eq!(s.codes(59, Some("GIT")).unwrap().len(), 1);
        assert_eq!(s.codes(59, Some("finance")).unwrap()[0].meta.issuer, "Bank");
        assert_eq!(s.codes(59, Some("ALI")).unwrap().len(), 1);
        assert_eq!(s.codes(59, Some("zzz")).unwrap().len(), 0);

        // Update / pin / reorder.
        s.update_account(&b.id, AccountPatch { pinned: Some(true), ..Default::default() }).unwrap();
        assert_eq!(s.accounts().unwrap()[0].issuer, "Bank");
        s.update_account(&b.id, AccountPatch { pinned: Some(false), ..Default::default() }).unwrap();
        s.reorder(&[b.id, g.id]).unwrap();
        assert_eq!(s.accounts().unwrap()[0].issuer, "Bank");
        s.reorder(&[g.id]).unwrap();
        let order: Vec<_> = s.accounts().unwrap().into_iter().map(|a| a.issuer).collect();
        assert_eq!(order, vec!["GitHub", "Bank"]);
        assert_eq!(s.reorder(&[[9; 16]]).unwrap_err(), CoreError::NotFound);

        // Settings.
        let mut st = s.settings().unwrap();
        st.auto_lock_secs = 60;
        st.clipboard_clear_secs = 10;
        st.lock_on_sleep = false;
        s.update_settings(st.clone()).unwrap();

        // Lock / unlock with right and wrong key.
        let rev = s.revision().unwrap();
        s.lock();
        assert_eq!(s.state(), VaultState::Locked);
        assert_eq!(s.codes(0, None).unwrap_err(), CoreError::Locked);
        assert_eq!(s.unlock(crypto::generate_vmk()).unwrap_err(), CoreError::CorruptedOrWrongKey);
        s.unlock(vmk.clone()).unwrap();
        assert_eq!(s.revision().unwrap(), rev);
        assert_eq!(s.settings().unwrap(), st);
        assert_eq!(s.accounts().unwrap().len(), 2);

        // Delete.
        s.delete_account(&g.id).unwrap();
        assert_eq!(s.delete_account(&g.id).unwrap_err(), CoreError::NotFound);
        assert_eq!(s.accounts().unwrap().len(), 1);

        // .bak holds the previous verified revision.
        let bak = std::fs::read(storage::backup_path(s.path())).unwrap();
        let (h, _) = format::open_vault(&bak, &vmk).unwrap();
        assert_eq!(h.revision, s.revision().unwrap() - 1);

        // Auto-lock.
        s.touch(1_000_000_000_000);
        assert!(!s.lock_if_idle(1_000_000_000_059));
        assert!(s.lock_if_idle(1_000_000_000_060));
        assert_eq!(s.state(), VaultState::Locked);

        // AlreadyInitialized.
        let mut s2 = VaultSession::new(s.path());
        let (k2, id2) = (crypto::generate_vmk(), model::new_uuid_v4());
        assert_eq!(
            s2.create(k2.clone(), id2, UnlockMode::Keystore, false, slot(&k2, &id2, "x"), None).unwrap_err(),
            CoreError::AlreadyInitialized
        );
    }

    #[test]
    fn external_modification_detected() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s1, vmk) = new_vault(dir.path(), None);
        let mut s2 = VaultSession::new(s1.path());
        s2.unlock(vmk).unwrap();
        s2.add_account(&acct("A", "a", b"aaaaaaaaaa", OtpParams::default())).unwrap();
        let e = s1.add_account(&acct("B", "b", b"bbbbbbbbbb", OtpParams::default())).unwrap_err();
        assert!(matches!(e, CoreError::Conflict { expected: 1, found: 2 }), "{e:?}");
    }

    #[test]
    fn hotp_counter_persists() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, vmk) = new_vault(dir.path(), None);
        let h = s
            .add_account(&acct(
                "H",
                "h",
                b"12345678901234567890",
                OtpParams { otp_type: OtpType::Hotp, ..Default::default() },
            ))
            .unwrap();
        assert_eq!(s.codes(0, None).unwrap()[0].code, "755224");
        assert_eq!(&*s.take_code(&h.id, 0).unwrap(), "755224");
        assert_eq!(&*s.take_code(&h.id, 0).unwrap(), "287082");
        s.lock();
        s.unlock(vmk).unwrap();
        assert_eq!(s.account(&h.id).unwrap().counter, 2);
        assert_eq!(s.codes(0, None).unwrap()[0].code, "359152");
    }

    #[test]
    fn passphrase_slot_change_but_never_remove() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, vmk) = new_vault(dir.path(), Some("recover me"));
        assert!(s.has_recovery().unwrap());
        s.add_account(&acct("A", "a", b"aaaaaaaaaa", OtpParams::default())).unwrap();
        s.lock();
        assert!(s.has_recovery().unwrap());
        assert_eq!(recover_vmk(s.path(), "nope").unwrap_err(), CoreError::WrongPassphrase);
        let (h, k) = recover_vmk(s.path(), "recover me").unwrap();
        assert_eq!(*k, *vmk);
        assert!(h.biometric());
        s.unlock(k).unwrap();
        assert_eq!(s.accounts().unwrap().len(), 1);
        // Change: the old passphrase stops working, the VMK (and keystore copy) stays.
        let sl = slot(&s.vmk_copy().unwrap(), &s.vault_id().unwrap(), "new pass");
        s.set_passphrase_slot(sl).unwrap();
        assert_eq!(recover_vmk(s.path(), "recover me").unwrap_err(), CoreError::WrongPassphrase);
        let (_, k2) = recover_vmk(s.path(), "new pass").unwrap();
        assert_eq!(*k2, *vmk);
        s.lock();
        s.unlock(vmk).unwrap();
    }

    #[test]
    fn creation_requires_passphrase_and_matching_app_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.d2fa");
        let mut s = VaultSession::new(&path);
        let vmk = crypto::generate_vmk();
        let id = model::new_uuid_v4();
        // App-password mode without a hash, or a hash in another mode: refused, nothing written.
        assert!(s.create(vmk.clone(), id, UnlockMode::KeystoreAppPassword, false, slot(&vmk, &id, "p"), None).is_err());
        assert!(s
            .create(vmk.clone(), id, UnlockMode::Keystore, false, slot(&vmk, &id, "p"), Some(app_pw("1234")))
            .is_err());
        assert!(!path.exists());
        s.create(vmk.clone(), id, UnlockMode::KeystoreAppPassword, false, slot(&vmk, &id, "p"), Some(app_pw("1234")))
            .unwrap();
        assert_eq!(read_header(&path).unwrap().flags, FLAG_APP_PASSWORD | FLAG_RECOVERY);
        assert!(s.app_password_hash().unwrap().is_some());
        s.lock();
        assert_eq!(s.unlock_mode().unwrap(), UnlockMode::KeystoreAppPassword, "readable while locked");
    }

    #[test]
    fn app_password_hash_lives_only_in_encrypted_payload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.d2fa");
        let mut s = VaultSession::new(&path);
        let vmk = crypto::generate_vmk();
        let id = model::new_uuid_v4();
        let h = app_pw("open sesame");
        s.create(vmk.clone(), id, UnlockMode::KeystoreAppPassword, false, slot(&vmk, &id, "p"), Some(h.clone()))
            .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let (_, aad_len) = VaultHeader::parse(&bytes).unwrap();
        let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        assert!(!contains(&bytes, &h.hash), "hash bytes not anywhere in the file");
        assert!(!contains(&bytes, &h.salt), "salt bytes not anywhere in the file");
        assert!(!contains(&bytes[..aad_len], b"app_password"));
        // ... but present after decryption, with schema 2.
        let (_, p) = format::open_vault(&bytes, &vmk).unwrap();
        assert_eq!(p.app_password.as_ref(), Some(&h));
        assert_eq!(p.schema_version, VaultPayload::SCHEMA_VERSION_APP_PASSWORD);
        p.app_password.as_ref().unwrap().verify("open sesame").unwrap();
    }

    #[test]
    fn unlock_with_check_rejects_without_unlocking() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, vmk) = new_vault(dir.path(), None);
        s.add_account(&acct("A", "a", b"aaaaaaaaaa", OtpParams::default())).unwrap();
        s.lock();
        let e = s.unlock_with_check(vmk.clone(), |_, _| Err(CoreError::WrongAppPassword)).unwrap_err();
        assert_eq!(e, CoreError::WrongAppPassword);
        assert_eq!(s.state(), VaultState::Locked);
        assert_eq!(s.codes(0, None).unwrap_err(), CoreError::Locked);
        s.unlock_with_check(vmk, |_, p| if p.accounts.len() == 1 { Ok(()) } else { Err(CoreError::Locked) }).unwrap();
        assert_eq!(s.state(), VaultState::Unlocked);
    }

    #[test]
    fn passphrase_only_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.d2fa");
        let mut s = VaultSession::new(&path);
        let vmk = crypto::generate_vmk();
        let id = model::new_uuid_v4();
        s.create(vmk.clone(), id, UnlockMode::PassphraseOnly, false, slot(&vmk, &id, "pw"), None).unwrap();
        assert_eq!(s.unlock_mode().unwrap(), UnlockMode::PassphraseOnly);
        s.lock();
        assert_eq!(s.unlock_mode().unwrap(), UnlockMode::PassphraseOnly, "readable while locked");
        let h = read_header(&path).unwrap();
        assert_eq!(h.flags & FLAG_PASSPHRASE_ONLY, FLAG_PASSPHRASE_ONLY);
        assert_eq!(recover_vmk(&path, "bad").unwrap_err(), CoreError::WrongPassphrase);
        let (_, k) = recover_vmk(&path, "pw").unwrap();
        s.unlock(k).unwrap();
        // -> Keystore (biometric), slot kept
        s.set_unlock_mode(UnlockMode::Keystore, true, None).unwrap();
        let h = s.header().unwrap();
        assert_eq!(h.unlock_mode(), UnlockMode::Keystore);
        assert!(h.biometric() && h.recovery.is_some());
        s.set_unlock_mode(UnlockMode::PassphraseOnly, false, None).unwrap();
        s.lock();
        assert_eq!(read_header(&path).unwrap().unlock_mode(), UnlockMode::PassphraseOnly);
        assert!(recover_vmk(&path, "pw").is_ok());
        // Flipping the PASSPHRASE_ONLY bit on disk breaks authentication.
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[7] ^= FLAG_PASSPHRASE_ONLY;
        assert_eq!(format::open_vault(&bytes, &vmk).unwrap_err(), CoreError::CorruptedOrWrongKey);
    }

    /// Every mode to every mode; the app-password hash exists exactly in
    /// app-password mode, and the payload schema follows it.
    #[test]
    fn switch_between_all_four_modes() {
        use UnlockMode::*;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.d2fa");
        let mut s = VaultSession::new(&path);
        let vmk = crypto::generate_vmk();
        let id = model::new_uuid_v4();
        s.create(vmk.clone(), id, KeystoreNoPrompt, false, slot(&vmk, &id, "pw"), None).unwrap();
        s.add_account(&acct("A", "a", b"aaaaaaaaaa", OtpParams::default())).unwrap();
        let modes = [Keystore, PassphraseOnly, KeystoreNoPrompt, KeystoreAppPassword];
        let ap = |m: UnlockMode| m.requires_app_password().then(|| app_pw("1234"));
        for from in modes {
            for to in modes {
                s.set_unlock_mode(from, false, ap(from)).unwrap();
                // Into app-password mode from elsewhere without a hash: refused, unchanged.
                if to == KeystoreAppPassword && from != KeystoreAppPassword {
                    assert_eq!(s.set_unlock_mode(to, false, None).unwrap_err(), CoreError::AppPasswordRequired);
                    assert_eq!(read_header(&path).unwrap().unlock_mode(), from);
                }
                s.set_unlock_mode(to, false, ap(to)).unwrap();
                let bytes = std::fs::read(&path).unwrap();
                let (h, p) = format::open_vault(&bytes, &vmk).unwrap();
                assert_eq!(h.unlock_mode(), to, "{from:?} -> {to:?}");
                assert_eq!(p.app_password.is_some(), to == KeystoreAppPassword);
                assert_eq!(p.schema_version, if to == KeystoreAppPassword { 2 } else { 1 });
                assert!(h.recovery.is_some());
                assert_eq!(p.accounts.len(), 1);
            }
        }
        // App-password mode keeps its hash when re-set without one, replaces it when given one.
        s.set_unlock_mode(KeystoreAppPassword, false, Some(app_pw("old1"))).unwrap();
        s.set_unlock_mode(KeystoreAppPassword, false, None).unwrap();
        s.app_password_hash().unwrap().unwrap().verify("old1").unwrap();
        s.set_unlock_mode(KeystoreAppPassword, false, Some(app_pw("new2"))).unwrap();
        assert!(s.app_password_hash().unwrap().unwrap().verify("old1").is_err());
        // Inconsistent combinations.
        assert!(s.set_unlock_mode(Keystore, false, Some(app_pw("x"))).is_err());
        assert!(s.set_unlock_mode(KeystoreAppPassword, true, None).is_err());
    }

    #[test]
    fn no_prompt_mode_create_and_switch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.d2fa");
        let mut s = VaultSession::new(&path);
        let vmk = crypto::generate_vmk();
        let id = model::new_uuid_v4();
        assert!(matches!(
            s.create(vmk.clone(), id, UnlockMode::KeystoreNoPrompt, true, slot(&vmk, &id, "pw"), None),
            Err(CoreError::InvalidInput(_))
        ));
        assert!(!path.exists(), "rejected combination writes nothing");
        s.create(vmk.clone(), id, UnlockMode::KeystoreNoPrompt, false, slot(&vmk, &id, "pw"), None).unwrap();
        s.add_account(&acct("A", "a", b"aaaaaaaaaa", OtpParams::default())).unwrap();
        s.lock();
        assert_eq!(s.unlock_mode().unwrap(), UnlockMode::KeystoreNoPrompt, "readable while locked");
        assert_eq!(read_header(&path).unwrap().flags, FLAG_NO_PROMPT | FLAG_RECOVERY);
        s.unlock(vmk.clone()).unwrap();
        s.set_unlock_mode(UnlockMode::Keystore, true, None).unwrap();
        assert_eq!(read_header(&path).unwrap().flags, FLAG_BIOMETRIC | FLAG_RECOVERY);
        assert!(matches!(s.set_unlock_mode(UnlockMode::KeystoreNoPrompt, true, None), Err(CoreError::InvalidInput(_))));
        s.set_unlock_mode(UnlockMode::KeystoreNoPrompt, false, None).unwrap();
        assert_eq!(read_header(&path).unwrap().flags, FLAG_NO_PROMPT | FLAG_RECOVERY, "biometric bit cleared");
        s.lock();
        s.unlock(vmk).unwrap();
        assert_eq!(s.accounts().unwrap().len(), 1);
    }

    #[test]
    fn backup_roundtrip_into_other_vault() {
        let d1 = tempfile::tempdir().unwrap();
        let d2 = tempfile::tempdir().unwrap();
        let (mut s1, _) = new_vault(d1.path(), None);
        s1.add_account(&acct("A", "a", b"aaaaaaaaaa", OtpParams::default())).unwrap();
        s1.add_account(&acct(
            "H",
            "h",
            b"hhhhhhhhhh",
            OtpParams { otp_type: OtpType::Hotp, counter: 4, ..Default::default() },
        ))
        .unwrap();
        let blob = s1.export_backup("pw", FAST).unwrap();
        let (mut s2, _) = new_vault(d2.path(), None);
        s2.add_account(&acct("A2", "dup", b"aaaaaaaaaa", OtpParams::default())).unwrap();
        let payload = format::open_backup(&blob, "pw").unwrap();
        assert_eq!(s2.merge_backup(&payload.accounts).unwrap(), 1);
        assert_eq!(s2.merge_backup(&payload.accounts).unwrap(), 0);
        let accts = s2.accounts().unwrap();
        assert_eq!(accts.len(), 2);
        assert_eq!(accts.iter().find(|a| a.issuer == "H").unwrap().counter, 4);
        assert_eq!(format::open_backup(&blob, "wrong").unwrap_err(), CoreError::CorruptedOrWrongKey);
    }

    #[test]
    fn staged_import() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _) = new_vault(dir.path(), None);
        s.add_account(&acct("Existing", "e", b"eeeeeeeeee", OtpParams::default())).unwrap();
        let c = s
            .stage_import(vec![
                acct("New1", "n", b"nnnnnnnnnn", OtpParams::default()),
                acct("Dup", "e", b"eeeeeeeeee", OtpParams::default()),
                acct("New1again", "n", b"nnnnnnnnnn", OtpParams::default()),
                acct("New2", "m", b"mmmmmmmmmm", OtpParams::default()),
            ])
            .unwrap();
        assert_eq!(c.iter().map(|c| c.duplicate).collect::<Vec<_>>(), vec![false, true, true, false]);
        assert!(s.commit_import(&[9]).is_err());
        assert_eq!(s.commit_import(&[0, 1, 2]).unwrap(), 1);
        assert!(!s.has_staged_import());
        assert!(s.commit_import(&[0]).is_err());
        s.stage_import(vec![acct("X", "x", b"xxxxxxxxxx", OtpParams::default())]).unwrap();
        s.lock();
        assert!(!s.has_staged_import());
    }
}
