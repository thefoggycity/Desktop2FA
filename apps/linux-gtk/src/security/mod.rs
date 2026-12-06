//! `PlatformSecurity` for Linux:
//! * keystore: the Freedesktop Secret Service (GNOME Keyring), one item per
//!   vault in the default collection, attributes `service` + `account` (= vault id);
//! * system authentication: polkit (`polkit.rs`);
//! * clipboard: GDK clipboard with the KDE secret hint (`clipboard.rs`).
//!
//! The Secret Service hands secrets to any process of the user while the
//! collection is unlocked, so the adapter reports `KeystoreIsolation::UserSession`
//! and the UI warns next to the keyring switch.

pub mod clipboard;
pub mod polkit;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use gtk::glib;
use secret_service::blocking::SecretService;
use secret_service::{EncryptionType, Error as SsError};
use vault_ffi::{BiometricKind, KeystoreIsolation, PlatformSecurity, SecurityError};
use zeroize::Zeroizing;

const ITEM_LABEL: &str = "Desktop 2FA vault key";
const SCHEMA: &str = "local.desktop2fa.VaultKey";

pub struct LinuxSecurity {
    service: String,
    /// The polkit policy is installed (checked once at startup).
    polkit_action: bool,
    /// Filled in by a background thread at startup (fprintd can be slow to start).
    fingerprint: Arc<OnceLock<bool>>,
}

impl LinuxSecurity {
    pub fn new(service: String) -> Self {
        let polkit_action = polkit::action_registered(polkit::UNLOCK_ACTION);
        let fingerprint = Arc::new(OnceLock::new());
        if polkit_action {
            let f = fingerprint.clone();
            std::thread::spawn(move || {
                let _ = f.set(polkit::fingerprint_enrolled());
            });
        }
        Self { service, polkit_action, fingerprint }
    }

    fn attributes<'a>(&'a self, vault_id: &'a str) -> HashMap<&'a str, &'a str> {
        HashMap::from([("service", self.service.as_str()), ("account", vault_id), ("xdg:schema", SCHEMA)])
    }

    fn connect() -> Result<SecretService<'static>, SecurityError> {
        SecretService::connect(EncryptionType::Dh).map_err(map_ss)
    }

    fn authenticate(&self) -> Result<(), SecurityError> {
        if !self.polkit_action {
            return Err(SecurityError::Unavailable { detail: "the Desktop 2FA polkit policy is not installed".into() });
        }
        match polkit::check_authorization(polkit::UNLOCK_ACTION) {
            Ok(polkit::AuthOutcome::Authorized) => Ok(()),
            Ok(polkit::AuthOutcome::Dismissed) => Err(SecurityError::Cancelled),
            Ok(polkit::AuthOutcome::Denied) => Err(SecurityError::AuthFailed),
            Err(detail) => Err(SecurityError::Unavailable { detail: format!("polkit: {detail}") }),
        }
    }
}

fn map_ss(e: SsError) -> SecurityError {
    match e {
        SsError::Prompt | SsError::PromptDisconnected => SecurityError::Cancelled,
        SsError::NoResult => SecurityError::NotFound,
        SsError::Unavailable => {
            SecurityError::Unavailable { detail: "no Secret Service (is GNOME Keyring running?)".into() }
        }
        SsError::Locked => SecurityError::Unavailable { detail: "the keyring is locked".into() },
        other => SecurityError::Unavailable { detail: other.to_string() },
    }
}

impl PlatformSecurity for LinuxSecurity {
    fn store_master_key(&self, vault_id: String, key: Vec<u8>, _require_biometric: bool) -> Result<(), SecurityError> {
        let key = Zeroizing::new(key);
        let ss = Self::connect()?;
        let coll = ss.get_default_collection().map_err(map_ss)?;
        coll.ensure_unlocked().map_err(map_ss)?;
        coll.create_item(ITEM_LABEL, self.attributes(&vault_id), &key, true, "application/octet-stream")
            .map_err(map_ss)?;
        Ok(())
    }

    fn load_master_key(
        &self,
        vault_id: String,
        _prompt_reason: String,
        authenticate_user: bool,
    ) -> Result<Vec<u8>, SecurityError> {
        if authenticate_user {
            self.authenticate()?;
        }
        let ss = Self::connect()?;
        let found = ss.search_items(self.attributes(&vault_id)).map_err(map_ss)?;
        let item = match (found.unlocked.into_iter().next(), found.locked.into_iter().next()) {
            (Some(i), _) => i,
            (None, Some(i)) => {
                i.unlock().map_err(map_ss)?; // GNOME Keyring asks for the keyring password
                i
            }
            (None, None) => return Err(SecurityError::NotFound),
        };
        item.get_secret().map_err(map_ss)
    }

    fn delete_master_key(&self, vault_id: String) -> Result<(), SecurityError> {
        let ss = Self::connect()?;
        let found = ss.search_items(self.attributes(&vault_id)).map_err(map_ss)?;
        if found.unlocked.is_empty() && found.locked.is_empty() {
            return Err(SecurityError::NotFound);
        }
        for item in found.unlocked.iter().chain(found.locked.iter()) {
            item.delete().map_err(map_ss)?;
        }
        Ok(())
    }

    fn biometric_available(&self) -> BiometricKind {
        if !self.polkit_action {
            BiometricKind::None
        } else if self.fingerprint.get() == Some(&true) {
            BiometricKind::PolkitFingerprint
        } else {
            BiometricKind::SystemPassword
        }
    }

    fn keystore_isolation(&self) -> KeystoreIsolation {
        KeystoreIsolation::UserSession
    }

    fn copy_concealed(&self, text: String, clear_after_secs: u32) -> Result<(), SecurityError> {
        let text = Zeroizing::new(text);
        let ctx = glib::MainContext::default();
        if ctx.is_owner() {
            return clipboard::copy_concealed(&text, clear_after_secs)
                .map_err(|detail| SecurityError::ClipboardFailed { detail });
        }
        // Called off the main thread: hand over and report success optimistically.
        let text = text.clone();
        ctx.invoke(move || {
            let _ = clipboard::copy_concealed(&text, clear_after_secs);
        });
        Ok(())
    }
}

/// Lets the engine own a `Box<dyn PlatformSecurity>` while the app keeps a handle.
pub struct Shared(pub Arc<LinuxSecurity>);

impl PlatformSecurity for Shared {
    fn store_master_key(&self, v: String, k: Vec<u8>, b: bool) -> Result<(), SecurityError> {
        self.0.store_master_key(v, k, b)
    }
    fn load_master_key(&self, v: String, r: String, a: bool) -> Result<Vec<u8>, SecurityError> {
        self.0.load_master_key(v, r, a)
    }
    fn delete_master_key(&self, v: String) -> Result<(), SecurityError> {
        self.0.delete_master_key(v)
    }
    fn biometric_available(&self) -> BiometricKind {
        self.0.biometric_available()
    }
    fn keystore_isolation(&self) -> KeystoreIsolation {
        self.0.keystore_isolation()
    }
    fn copy_concealed(&self, t: String, s: u32) -> Result<(), SecurityError> {
        self.0.copy_concealed(t, s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round trip against the real Secret Service of this session, under a
    /// random `local.desktop2fa.test.<n>` service attribute (only that item is
    /// touched). Opt in with D2FA_TEST_SECRET_SERVICE=1.
    #[test]
    fn secret_service_round_trip() {
        if std::env::var("D2FA_TEST_SECRET_SERVICE").as_deref() != Ok("1") {
            eprintln!("skipped (set D2FA_TEST_SECRET_SERVICE=1)");
            return;
        }
        let n: u64 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
        let sec = LinuxSecurity::new(format!("local.desktop2fa.test.{n}"));
        let id = "00000000-0000-4000-8000-000000000001".to_string();
        assert!(matches!(sec.load_master_key(id.clone(), String::new(), false), Err(SecurityError::NotFound)));
        sec.store_master_key(id.clone(), vec![7; 32], false).unwrap();
        assert_eq!(sec.load_master_key(id.clone(), String::new(), false).unwrap(), vec![7; 32]);
        sec.store_master_key(id.clone(), vec![9; 32], false).unwrap(); // replaces
        assert_eq!(sec.load_master_key(id.clone(), String::new(), false).unwrap(), vec![9; 32]);
        sec.delete_master_key(id.clone()).unwrap();
        assert!(matches!(sec.delete_master_key(id.clone()), Err(SecurityError::NotFound)));
        assert_eq!(sec.keystore_isolation(), KeystoreIsolation::UserSession);
    }

    /// The engine against the real keyring: no-prompt vault, lock, unlock from
    /// the keyring, keyring off (entry deleted), repair, reset. Same opt-in.
    #[test]
    fn engine_with_real_keyring() {
        use vault_ffi::{SecurityError as SE, UnlockMode, VaultEngine, VaultError, VaultStatus};
        if std::env::var("D2FA_TEST_SECRET_SERVICE").as_deref() != Ok("1") {
            eprintln!("skipped (set D2FA_TEST_SECRET_SERVICE=1)");
            return;
        }
        let n: u64 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
        let sec = Arc::new(LinuxSecurity::new(format!("local.desktop2fa.test.{n}")));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.d2fa").to_string_lossy().into_owned();
        let e = VaultEngine::new(path, Box::new(Shared(sec.clone()))).unwrap();
        e.initialize(UnlockMode::KeystoreNoPrompt, "correct horse".into(), None, false).unwrap();
        let id = e.vault_id().unwrap();
        e.import_uri("otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&issuer=A".into()).unwrap();
        e.lock();
        assert_eq!(e.status(), VaultStatus::Locked);
        e.unlock(String::new()).unwrap(); // from the keyring, no prompt
        assert_eq!(e.list_codes(0, None).unwrap().len(), 1);

        // Keyring off: the entry is deleted; only the passphrase opens it.
        e.set_unlock_mode(UnlockMode::PassphraseOnly, None, None, false).unwrap();
        assert!(matches!(sec.load_master_key(id.clone(), String::new(), false), Err(SE::NotFound)));
        e.lock();
        assert!(matches!(e.unlock(String::new()), Err(VaultError::PassphraseRequired)));

        // Back on (needs the passphrase), then lose the item and repair it.
        e.unlock_with_vault_passphrase("correct horse".into(), false).unwrap();
        e.set_unlock_mode(UnlockMode::KeystoreNoPrompt, Some("correct horse".into()), None, false).unwrap();
        sec.delete_master_key(id.clone()).unwrap();
        e.lock();
        assert!(matches!(e.unlock(String::new()), Err(VaultError::Security { source: SE::NotFound })));
        e.unlock_with_vault_passphrase("correct horse".into(), true).unwrap();
        e.lock();
        e.unlock(String::new()).unwrap();

        e.reset().unwrap();
        assert!(matches!(sec.load_master_key(id, String::new(), false), Err(SE::NotFound)));
    }
}
