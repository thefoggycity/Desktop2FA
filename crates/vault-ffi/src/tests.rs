//! Engine-level tests with an in-memory `PlatformSecurity`.

use super::*;
use std::collections::HashMap;
use std::sync::mpsc;
use std::time::Duration;

#[derive(Default)]
struct MockState {
    keys: Mutex<HashMap<String, (Vec<u8>, bool)>>,
    clipboard: Mutex<Vec<(String, u32)>>,
    loads: AtomicU64,
    /// `authenticate_user` of every load_master_key call, in order.
    auth_requests: Mutex<Vec<bool>>,
    cancel_next_load: Mutex<bool>,
    /// If set, load_master_key blocks until a message arrives.
    block_load: Mutex<Option<mpsc::Receiver<()>>>,
}

struct Mock(Arc<MockState>);

impl PlatformSecurity for Mock {
    fn store_master_key(&self, vault_id: String, key: Vec<u8>, require_biometric: bool) -> Result<(), SecurityError> {
        self.0.keys.lock().unwrap().insert(vault_id, (key, require_biometric));
        Ok(())
    }
    fn load_master_key(
        &self,
        vault_id: String,
        _prompt_reason: String,
        authenticate_user: bool,
    ) -> Result<Vec<u8>, SecurityError> {
        self.0.loads.fetch_add(1, Ordering::SeqCst);
        self.0.auth_requests.lock().unwrap().push(authenticate_user);
        if let Some(rx) = self.0.block_load.lock().unwrap().take() {
            rx.recv().unwrap();
        }
        if std::mem::take(&mut *self.0.cancel_next_load.lock().unwrap()) {
            return Err(SecurityError::Cancelled);
        }
        self.0.keys.lock().unwrap().get(&vault_id).map(|k| k.0.clone()).ok_or(SecurityError::NotFound)
    }
    fn delete_master_key(&self, vault_id: String) -> Result<(), SecurityError> {
        self.0.keys.lock().unwrap().remove(&vault_id).map(|_| ()).ok_or(SecurityError::NotFound)
    }
    fn biometric_available(&self) -> BiometricKind {
        BiometricKind::None
    }
    fn keystore_isolation(&self) -> KeystoreIsolation {
        KeystoreIsolation::UserSession
    }
    fn copy_concealed(&self, text: String, clear_after_secs: u32) -> Result<(), SecurityError> {
        self.0.clipboard.lock().unwrap().push((text, clear_after_secs));
        Ok(())
    }
}

fn engine(dir: &std::path::Path) -> (Arc<VaultEngine>, Arc<MockState>) {
    let st = Arc::new(MockState::default());
    let e =
        VaultEngine::new(dir.join("vault.d2fa").to_string_lossy().into_owned(), Box::new(Mock(st.clone()))).unwrap();
    (e, st)
}

fn engine_with(dir: &std::path::Path, st: &Arc<MockState>) -> Arc<VaultEngine> {
    VaultEngine::new(dir.join("vault.d2fa").to_string_lossy().into_owned(), Box::new(Mock(st.clone()))).unwrap()
}

impl MockState {
    fn auth_requests(&self) -> Vec<bool> {
        self.auth_requests.lock().unwrap().clone()
    }
    fn key_entry(&self, vid: &str) -> Option<(Vec<u8>, bool)> {
        self.keys.lock().unwrap().get(vid).cloned()
    }
}

const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"

const PW: &str = "vault passphrase 1";

impl MockState {
    fn loads(&self) -> u64 {
        self.loads.load(Ordering::SeqCst)
    }
    fn has_key(&self) -> bool {
        !self.keys.lock().unwrap().is_empty()
    }
}

/// Engine with a fresh vault in `mode` (app password "1234" for app-password mode).
fn init(dir: &std::path::Path, mode: UnlockMode) -> (Arc<VaultEngine>, Arc<MockState>) {
    let (e, st) = engine(dir);
    let ap = (mode == UnlockMode::KeystoreAppPassword).then(|| "1234".to_string());
    e.initialize(mode, PW.into(), ap, false).unwrap();
    (e, st)
}

fn add_rfc(e: &VaultEngine) -> AccountSummary {
    e.import_uri(format!("otpauth://totp/ACME:alice?secret={RFC_SECRET_B32}&issuer=ACME")).unwrap().remove(0)
}

/// Load a fixture vault into a temp dir and its dev key into a mock keystore.
fn fixture_engine(name: &str, dir: &std::path::Path, biometric: bool) -> (Arc<VaultEngine>, Arc<MockState>, String) {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vault-core/tests/fixtures");
    std::fs::copy(fixtures.join(name), dir.join("vault.d2fa")).unwrap();
    let text = std::fs::read_to_string(fixtures.join(format!("{name}.devkey"))).unwrap();
    let line = text.lines().find(|l| !l.starts_with('#')).unwrap();
    let mut it = line.split_whitespace();
    let (id, hex) = (it.next().unwrap().to_string(), it.next().unwrap());
    let key: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    let st = Arc::new(MockState::default());
    st.keys.lock().unwrap().insert(id.clone(), (key, biometric));
    (engine_with(dir, &st), st, id)
}

#[test]
fn init_import_list_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = engine(dir.path());
    assert_eq!(e.status(), VaultStatus::Uninitialized);
    assert!(e.vault_id().is_none());
    assert!(matches!(e.list_codes(0, None), Err(VaultError::Locked)));
    e.initialize(UnlockMode::Keystore, PW.into(), None, true).unwrap();
    assert_eq!(e.status(), VaultStatus::Unlocked);
    let vid = e.vault_id().unwrap();
    assert!(st.keys.lock().unwrap().get(&vid).unwrap().1, "require_biometric passed through");
    assert!(matches!(e.initialize(UnlockMode::Keystore, PW.into(), None, false), Err(VaultError::AlreadyInitialized)));
    assert!(e.has_vault_passphrase());

    let added = e.import_uri(format!("otpauth://totp/ACME:alice?secret={RFC_SECRET_B32}&issuer=ACME")).unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].issuer, "ACME");
    assert_eq!(added[0].algorithm, HashAlgorithmDto::Sha1);
    assert!(matches!(
        e.import_uri(format!("otpauth://totp/Other:x?secret={RFC_SECRET_B32}")),
        Err(VaultError::DuplicateAccount { .. })
    ));
    assert!(matches!(e.import_uri("otpauth://totp/x".into()), Err(VaultError::InvalidUri { .. })));

    let codes = e.list_codes(59, None).unwrap();
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0].code, "287082");
    assert_eq!(codes[0].remaining_secs, 1);
    assert!(codes[0].next_code.is_some());
    assert_eq!(e.list_codes(59, Some("acme".into())).unwrap().len(), 1);
    assert_eq!(e.list_codes(59, Some("nobody".into())).unwrap().len(), 0);

    e.copy_code(added[0].id.clone(), 59).unwrap();
    assert_eq!(st.clipboard.lock().unwrap().last().unwrap(), &("287082".to_string(), 30));
    assert!(matches!(e.copy_code("not-a-uuid".into(), 59), Err(VaultError::NotFound)));

    // Manual add, settings, update, reorder, delete.
    let m = e
        .add_manual(ManualAccountInput {
            issuer: "Manual".into(),
            label: "me".into(),
            base32_secret: "jbsw y3dp ehpk 3pxp".into(),
            otp_type: OtpTypeDto::Totp,
            algorithm: HashAlgorithmDto::Sha384,
            digits: 8,
            period: 60,
            counter: 0,
            tags: vec!["t1".into()],
        })
        .unwrap();
    assert_eq!(m.algorithm, HashAlgorithmDto::Sha384);
    assert!(matches!(
        e.add_manual(ManualAccountInput {
            issuer: "Bad".into(),
            label: "".into(),
            base32_secret: "!!!".into(),
            otp_type: OtpTypeDto::Totp,
            algorithm: HashAlgorithmDto::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            tags: vec![],
        }),
        Err(VaultError::InvalidInput { .. })
    ));
    e.update_settings(VaultSettingsDto { auto_lock_secs: 10, clipboard_clear_secs: 5, lock_on_sleep: false }).unwrap();
    assert_eq!(e.get_settings().unwrap().clipboard_clear_secs, 5);
    let u = e.update_account(m.id.clone(), AccountPatch { pinned: Some(true), ..Default::default() }).unwrap();
    assert!(u.pinned);
    assert_eq!(e.list_codes(0, None).unwrap()[0].account.id, m.id);
    e.update_account(m.id.clone(), AccountPatch { pinned: Some(false), ..Default::default() }).unwrap();
    e.reorder_accounts(vec![m.id.clone(), added[0].id.clone()]).unwrap();
    assert_eq!(e.list_codes(0, None).unwrap()[0].account.id, m.id);
    e.delete_account(m.id.clone()).unwrap();
    assert_eq!(e.list_codes(0, None).unwrap().len(), 1);

    // Idle auto-lock.
    let t0 = vault_core::unix_now() + 1_000;
    e.note_activity(t0);
    assert!(!e.lock_if_idle(t0 + 5));
    assert!(e.lock_if_idle(t0 + 10));
    assert_eq!(e.status(), VaultStatus::Locked);

    // Fresh engine (app restart) unlocks via keystore.
    let e2 = engine_with(dir.path(), &st);
    assert_eq!(e2.status(), VaultStatus::Locked);
    e2.unlock("Unlock".into()).unwrap();
    assert_eq!(e2.list_codes(59, None).unwrap()[0].code, "287082");
    assert_eq!(st.auth_requests(), vec![true], "system-auth mode asks the adapter to authenticate");

    // Cancelled prompt.
    e2.lock();
    *st.cancel_next_load.lock().unwrap() = true;
    assert!(matches!(e2.unlock("x".into()), Err(VaultError::Security { source: SecurityError::Cancelled })));
    assert_eq!(e2.status(), VaultStatus::Locked);
}

#[test]
fn passphrase_is_mandatory_at_creation() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = engine(dir.path());
    for mode in [UnlockMode::Keystore, UnlockMode::PassphraseOnly, UnlockMode::KeystoreNoPrompt] {
        assert!(matches!(e.initialize(mode, "".into(), None, false), Err(VaultError::InvalidInput { .. })));
        assert!(matches!(e.initialize(mode, "short7!".into(), None, false), Err(VaultError::InvalidInput { .. })));
    }
    // App-password mode: the app password is required and at least 4 characters.
    assert!(matches!(
        e.initialize(UnlockMode::KeystoreAppPassword, PW.into(), None, false),
        Err(VaultError::AppPasswordRequired)
    ));
    assert!(matches!(
        e.initialize(UnlockMode::KeystoreAppPassword, PW.into(), Some("123".into()), false),
        Err(VaultError::InvalidInput { .. })
    ));
    assert!(matches!(
        e.initialize(UnlockMode::Keystore, PW.into(), Some("1234".into()), false),
        Err(VaultError::InvalidInput { .. })
    ));
    assert!(matches!(
        e.initialize(UnlockMode::KeystoreNoPrompt, PW.into(), None, true),
        Err(VaultError::InvalidInput { .. })
    ));
    assert_eq!(e.status(), VaultStatus::Uninitialized);
    assert!(!st.has_key(), "refused creation stores nothing");
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    // 8 characters (counted as characters, not bytes) is enough.
    e.initialize(UnlockMode::KeystoreNoPrompt, "ünïcödé!".into(), None, false).unwrap();
    assert!(e.has_vault_passphrase());
    e.lock();
    e.unlock_with_vault_passphrase("ünïcödé!".into(), false).unwrap();
}

#[test]
fn hotp_counter_persists_through_copy_code() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = init(dir.path(), UnlockMode::Keystore);
    let a = e.import_uri(format!("otpauth://hotp/H:h?secret={RFC_SECRET_B32}&counter=0")).unwrap().remove(0);
    assert_eq!(e.list_codes(0, None).unwrap()[0].code, "755224");
    assert_eq!(e.list_codes(0, None).unwrap()[0].remaining_secs, 0);
    e.copy_code(a.id.clone(), 0).unwrap();
    e.copy_code(a.id.clone(), 0).unwrap();
    let clip: Vec<String> = st.clipboard.lock().unwrap().iter().map(|c| c.0.clone()).collect();
    assert_eq!(clip, vec!["755224", "287082"]);
    e.lock();
    let e2 = engine_with(dir.path(), &st);
    e2.unlock("x".into()).unwrap();
    let v = e2.list_codes(0, None).unwrap();
    assert_eq!(v[0].account.counter, 2);
    assert_eq!(v[0].code, "359152");
}

/// The vault passphrase unlocks in every keystore mode and repairs a missing
/// keystore entry (keeping the mode's biometric flag).
#[test]
fn vault_passphrase_repairs_missing_keystore_entry_in_every_keystore_mode() {
    for mode in [UnlockMode::Keystore, UnlockMode::KeystoreNoPrompt, UnlockMode::KeystoreAppPassword] {
        let dir = tempfile::tempdir().unwrap();
        let (e, st) = engine(dir.path());
        let ap = (mode == UnlockMode::KeystoreAppPassword).then(|| "1234".to_string());
        e.initialize(mode, PW.into(), ap, mode == UnlockMode::Keystore).unwrap();
        add_rfc(&e);
        e.lock();
        st.keys.lock().unwrap().clear();
        let r = match mode {
            UnlockMode::KeystoreAppPassword => e.unlock_with_app_password("1234".into()),
            _ => e.unlock("x".into()),
        };
        assert!(matches!(r, Err(VaultError::Security { source: SecurityError::NotFound })), "{mode:?}");
        assert!(matches!(e.unlock_with_vault_passphrase("wrong".into(), true), Err(VaultError::WrongPassphrase)));
        assert!(!st.has_key(), "wrong passphrase must not touch the keystore");
        e.unlock_with_vault_passphrase(PW.into(), true).unwrap();
        assert_eq!(e.list_codes(59, None).unwrap()[0].code, "287082");
        let vid = e.vault_id().unwrap();
        assert_eq!(st.key_entry(&vid).unwrap().1, mode == UnlockMode::Keystore, "biometric flag preserved");
        e.lock();
        match mode {
            UnlockMode::KeystoreAppPassword => e.unlock_with_app_password("1234".into()).unwrap(),
            _ => e.unlock("x".into()).unwrap(),
        }
        assert_eq!(e.status(), VaultStatus::Unlocked);
    }
}

#[test]
fn vault_passphrase_change_and_set_rules() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = init(dir.path(), UnlockMode::Keystore);
    // Already set: set_vault_passphrase is refused (it is for slot-less vaults).
    assert!(matches!(e.set_vault_passphrase("another one".into(), "r".into()), Err(VaultError::InvalidInput { .. })));
    // Change needs the current one.
    assert!(matches!(
        e.change_vault_passphrase("nope".into(), "new passphrase".into()),
        Err(VaultError::WrongPassphrase)
    ));
    assert!(matches!(e.change_vault_passphrase(PW.into(), "short".into()), Err(VaultError::InvalidInput { .. })));
    let loads = st.loads();
    e.change_vault_passphrase(PW.into(), "new passphrase".into()).unwrap();
    assert_eq!(st.loads(), loads, "no keystore access, the VMK is unchanged");
    e.lock();
    assert!(matches!(e.unlock_with_vault_passphrase(PW.into(), false), Err(VaultError::WrongPassphrase)));
    e.unlock_with_vault_passphrase("new passphrase".into(), false).unwrap();
    e.lock();
    e.unlock("x".into()).unwrap(); // keystore copy still valid
    assert!(e.has_vault_passphrase());
    // Locked: nothing can be changed.
    e.lock();
    assert!(matches!(e.change_vault_passphrase("new passphrase".into(), "x".repeat(9)), Err(VaultError::Locked)));
}

#[test]
fn export_uri_requires_reauth_with_matching_key() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = init(dir.path(), UnlockMode::Keystore);
    let a = add_rfc(&e);
    let before = st.loads();
    let uri = e.export_account_uri(a.id.clone(), "Reveal secret".into()).unwrap();
    assert_eq!(st.loads(), before + 1, "export must call load_master_key");
    assert_eq!(st.auth_requests().last(), Some(&true));
    assert!(uri.starts_with("otpauth://totp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME"), "{uri}");

    *st.cancel_next_load.lock().unwrap() = true;
    assert!(matches!(
        e.export_account_uri(a.id.clone(), "r".into()),
        Err(VaultError::Security { source: SecurityError::Cancelled })
    ));
    let vid = e.vault_id().unwrap();
    st.keys.lock().unwrap().insert(vid, (vec![0u8; 32], false));
    assert!(matches!(
        e.export_account_uri(a.id.clone(), "r".into()),
        Err(VaultError::Security { source: SecurityError::AuthFailed })
    ));
    let before = st.loads();
    assert!(matches!(e.export_account_uri(format_uuid(&[1; 16]), "r".into()), Err(VaultError::NotFound)));
    assert_eq!(st.loads(), before);
    // The vault passphrase works as an alternative in this mode too.
    assert!(e.export_account_uri_with_passphrase(a.id.clone(), PW.into()).unwrap().contains(RFC_SECRET_B32));
    assert!(matches!(e.export_account_uri_with_passphrase(a.id.clone(), "x".into()), Err(VaultError::WrongPassphrase)));
    assert!(matches!(
        e.export_account_uri_with_app_password(a.id.clone(), "1234".into()),
        Err(VaultError::InvalidInput { .. })
    ));
    e.lock();
    assert!(matches!(e.export_account_uri(a.id, "r".into()), Err(VaultError::Locked)));
}

/// Export re-authentication per mode.
#[test]
fn export_reauth_per_mode() {
    use UnlockMode::*;
    for mode in [Keystore, PassphraseOnly, KeystoreNoPrompt, KeystoreAppPassword] {
        let dir = tempfile::tempdir().unwrap();
        let (e, st) = init(dir.path(), mode);
        let a = add_rfc(&e);
        let loads = st.loads();
        let os = e.export_account_uri(a.id.clone(), "r".into());
        match mode {
            Keystore => {
                assert!(os.unwrap().contains(RFC_SECRET_B32));
                assert_eq!(st.auth_requests(), vec![true]);
            }
            PassphraseOnly => assert!(matches!(os, Err(VaultError::PassphraseRequired))),
            KeystoreAppPassword => assert!(matches!(os, Err(VaultError::AppPasswordRequired))),
            KeystoreNoPrompt => assert!(os.unwrap().contains(RFC_SECRET_B32)),
        }
        if mode != Keystore {
            assert_eq!(st.loads(), loads, "{mode:?}: adapter not called");
        }
        let app = e.export_account_uri_with_app_password(a.id.clone(), "1234".into());
        if mode == KeystoreAppPassword {
            assert!(app.unwrap().contains(RFC_SECRET_B32));
            assert!(matches!(
                e.export_account_uri_with_app_password(a.id.clone(), "4321".into()),
                Err(VaultError::WrongAppPassword)
            ));
            assert_eq!(st.loads(), loads, "app password checked in memory, no keystore access");
        } else {
            assert!(matches!(app, Err(VaultError::InvalidInput { .. })), "{mode:?}");
        }
        assert!(e.export_account_uri_with_passphrase(a.id.clone(), PW.into()).unwrap().contains(RFC_SECRET_B32));
    }
}

#[test]
fn staged_2fas_import() {
    let dir = tempfile::tempdir().unwrap();
    let (e, _st) = engine(dir.path());
    assert!(matches!(e.stage_import("x".into(), None), Err(VaultError::Locked)));
    e.initialize(UnlockMode::Keystore, PW.into(), None, false).unwrap();
    e.import_uri(format!("otpauth://totp/Existing:e?secret={RFC_SECRET_B32}")).unwrap();
    let file = format!(
        r#"{{"services":[
            {{"name":"GitHub","secret":"JBSWY3DPEHPK3PXP","otp":{{"account":"alice","issuer":"GitHub","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}}}},
            {{"name":"Dup","secret":"{RFC_SECRET_B32}","otp":{{"account":"e"}}}},
            {{"name":"Steam","secret":"MZXW6YTBOI","otp":{{"tokenType":"STEAM"}}}}
        ],"schemaVersion":4}}"#
    );
    let c = e.stage_import(file, None).unwrap();
    assert_eq!(c.len(), 3);
    assert_eq!(c.iter().map(|c| c.duplicate).collect::<Vec<_>>(), vec![false, true, false]);
    assert_eq!(c[2].otp_type, OtpTypeDto::Steam);
    assert_eq!(e.commit_import(vec![0, 1, 2]).unwrap(), 2);
    assert_eq!(e.list_codes(59, None).unwrap().len(), 3);
    assert!(e.commit_import(vec![0]).is_err(), "stage cleared after commit");

    let enc = vault_core::import::encrypt_2fas_for_tests(
        r#"[{"name":"Enc","secret":"KRSXG5DTMVRXEZLU","otp":{"account":"bob"}}]"#,
        "pw",
        &[1u8; 256],
        &[2u8; 12],
    );
    let file = format!(r#"{{"services":[],"servicesEncrypted":"{enc}","schemaVersion":4}}"#);
    assert!(matches!(e.stage_import(file.clone(), None), Err(VaultError::ImportPasswordRequired)));
    assert!(matches!(e.stage_import(file.clone(), Some("nope".into())), Err(VaultError::ImportWrongPassword)));
    assert_eq!(e.stage_import(file, Some("pw".into())).unwrap().len(), 1);
    e.cancel_import();
    assert!(e.commit_import(vec![0]).is_err());
    assert!(matches!(e.stage_import("garbage".into(), None), Err(VaultError::UnsupportedImportFile { .. })));
}

#[test]
fn encrypted_backup_roundtrip_between_vaults() {
    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let (e1, _) = init(d1.path(), UnlockMode::Keystore);
    let (e2, _) = init(d2.path(), UnlockMode::PassphraseOnly);
    e1.import_uri(format!("otpauth://totp/A:a?secret={RFC_SECRET_B32}")).unwrap();
    e1.import_uri("otpauth://hotp/H:h?secret=JBSWY3DPEHPK3PXP&counter=5".into()).unwrap();
    let blob = e1.export_encrypted_backup("backup pass".into()).unwrap();
    assert!(matches!(e2.import_encrypted_backup(blob.clone(), "nope".into()), Err(VaultError::CorruptedOrWrongKey)));
    assert_eq!(e2.import_encrypted_backup(blob.clone(), "backup pass".into()).unwrap(), 2);
    assert_eq!(e2.import_encrypted_backup(blob, "backup pass".into()).unwrap(), 0);
    let v = e2.list_codes(59, None).unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!(v.iter().find(|c| c.account.issuer == "H").unwrap().account.counter, 5);
}

#[test]
fn status_and_list_codes_do_not_block_on_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = init(dir.path(), UnlockMode::Keystore);
    e.lock();
    let (tx, rx) = mpsc::channel();
    *st.block_load.lock().unwrap() = Some(rx);
    let e2 = e.clone();
    let t = std::thread::spawn(move || e2.unlock("slow prompt".into()));
    while st.loads() == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    let (done_tx, done_rx) = mpsc::channel();
    let e3 = e.clone();
    std::thread::spawn(move || {
        let s = e3.status();
        let l = e3.list_codes(0, None).is_err();
        e3.lock(); // e.g. system sleep during the prompt
        done_tx.send((s, l)).unwrap();
    });
    let (s, l) = done_rx.recv_timeout(Duration::from_secs(5)).expect("status/list_codes blocked by prompt");
    assert_eq!(s, VaultStatus::Locked);
    assert!(l);
    tx.send(()).unwrap();
    assert!(matches!(t.join().unwrap(), Err(VaultError::Locked)));
    assert_eq!(e.status(), VaultStatus::Locked);
    e.unlock("again".into()).unwrap();
    assert_eq!(e.status(), VaultStatus::Unlocked);
}

#[test]
fn reset_removes_file_and_key() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = init(dir.path(), UnlockMode::Keystore);
    add_rfc(&e);
    e.reset().unwrap();
    assert_eq!(e.status(), VaultStatus::Uninitialized);
    assert!(!st.has_key());
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none(), "vault and .bak deleted");
    e.initialize(UnlockMode::Keystore, PW.into(), None, false).unwrap();
    assert_eq!(e.status(), VaultStatus::Unlocked);
}

#[test]
fn qr_import_errors() {
    let dir = tempfile::tempdir().unwrap();
    let (e, _) = init(dir.path(), UnlockMode::Keystore);
    assert!(matches!(e.import_qr_rgba(8, 8, vec![255; 256]), Err(VaultError::QrNotFound)));
    assert!(matches!(e.import_qr_rgba(8, 8, vec![255; 3]), Err(VaultError::InvalidInput { .. })));
}

#[test]
fn passphrase_only_mode_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = engine(dir.path());
    assert_eq!(e.unlock_mode(), None);
    e.initialize(UnlockMode::PassphraseOnly, "pass phrase".into(), None, false).unwrap();
    assert_eq!(e.status(), VaultStatus::Unlocked);
    assert_eq!(e.unlock_mode(), Some(UnlockMode::PassphraseOnly));
    assert!(e.has_vault_passphrase());
    assert!(!st.has_key(), "keystore untouched in passphrase-only mode");
    add_rfc(&e);
    e.lock();
    let e = engine_with(dir.path(), &st);
    assert_eq!(e.unlock_mode(), Some(UnlockMode::PassphraseOnly));
    assert!(matches!(e.unlock("x".into()), Err(VaultError::PassphraseRequired)));
    assert!(matches!(e.unlock_with_app_password("1234".into()), Err(VaultError::InvalidInput { .. })));
    assert_eq!(st.loads(), 0, "no keystore access in passphrase-only mode");
    assert!(matches!(e.unlock_with_vault_passphrase("wrong".into(), false), Err(VaultError::WrongPassphrase)));
    e.unlock_with_vault_passphrase("pass phrase".into(), true).unwrap(); // rebind ignored in this mode
    assert!(!st.has_key());
    assert_eq!(e.list_codes(59, None).unwrap()[0].code, "287082");
    // Tampering with the mode flag on disk is detected.
    e.lock();
    let path = dir.path().join("vault.d2fa");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[7] &= !0b100; // clear PASSPHRASE_ONLY -> would make the UI try the keystore
    std::fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        e.unlock_with_vault_passphrase("pass phrase".into(), false),
        Err(VaultError::CorruptedOrWrongKey)
    ));
}

#[test]
fn no_prompt_mode_never_asks_adapter_to_authenticate() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = init(dir.path(), UnlockMode::KeystoreNoPrompt);
    assert_eq!(e.unlock_mode(), Some(UnlockMode::KeystoreNoPrompt));
    let vid = e.vault_id().unwrap();
    assert!(!st.key_entry(&vid).unwrap().1, "stored without require-biometric");
    let a = add_rfc(&e);
    let uri = e.export_account_uri(a.id.clone(), "r".into()).unwrap();
    assert!(uri.contains(RFC_SECRET_B32));
    assert_eq!(st.loads(), 0);
    e.lock();
    let e = engine_with(dir.path(), &st);
    assert_eq!(e.status(), VaultStatus::Locked);
    e.unlock("unlock".into()).unwrap();
    assert_eq!(e.list_codes(59, None).unwrap()[0].code, "287082");
    e.lock();
    e.unlock("unlock".into()).unwrap();
    assert_eq!(st.auth_requests(), vec![false, false]);
    e.lock();
    st.keys.lock().unwrap().clear();
    assert!(matches!(e.unlock("x".into()), Err(VaultError::Security { source: SecurityError::NotFound })));
    assert_eq!(e.status(), VaultStatus::Locked);
    assert!(st.auth_requests().iter().all(|a| !a));
}

/// App-password mode: the engine enforces the password; the adapter is never
/// asked to authenticate; a wrong password leaves everything locked.
#[test]
fn app_password_mode_unlock_wrong_password_and_change() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = engine(dir.path());
    e.initialize(UnlockMode::KeystoreAppPassword, PW.into(), Some("1234".into()), false).unwrap();
    assert_eq!(e.status(), VaultStatus::Unlocked);
    assert_eq!(e.unlock_mode(), Some(UnlockMode::KeystoreAppPassword));
    let vid = e.vault_id().unwrap();
    assert!(!st.key_entry(&vid).unwrap().1);
    add_rfc(&e);
    e.lock();

    // App relaunch.
    let e = engine_with(dir.path(), &st);
    assert_eq!(e.unlock_mode(), Some(UnlockMode::KeystoreAppPassword), "mode readable while locked");
    // The plain keystore path refuses without touching the keystore.
    assert!(matches!(e.unlock("x".into()), Err(VaultError::AppPasswordRequired)));
    assert_eq!(st.loads(), 0);
    // Wrong password: stays locked and exposes nothing.
    for wrong in ["", "123", "12345", "4321"] {
        assert!(matches!(e.unlock_with_app_password(wrong.into()), Err(VaultError::WrongAppPassword)), "{wrong:?}");
        assert_eq!(e.status(), VaultStatus::Locked);
        assert!(matches!(e.list_codes(59, None), Err(VaultError::Locked)));
        assert!(matches!(e.get_settings(), Err(VaultError::Locked)));
        assert!(matches!(e.copy_code(format_uuid(&[1; 16]), 0), Err(VaultError::Locked)));
    }
    assert!(st.clipboard.lock().unwrap().is_empty());
    e.unlock_with_app_password("1234".into()).unwrap();
    assert_eq!(e.list_codes(59, None).unwrap()[0].code, "287082");
    assert!(st.auth_requests().iter().all(|a| !a), "adapter never asked to authenticate");

    // Change the app password: needs the vault passphrase.
    assert!(matches!(
        e.set_unlock_mode(UnlockMode::KeystoreAppPassword, None, Some("5678".into()), false),
        Err(VaultError::PassphraseRequired)
    ));
    assert!(matches!(e.change_app_password("wrong".into(), "5678".into()), Err(VaultError::WrongPassphrase)));
    assert!(matches!(e.change_app_password(PW.into(), "56".into()), Err(VaultError::InvalidInput { .. })));
    e.change_app_password(PW.into(), "5678".into()).unwrap();
    e.lock();
    assert!(matches!(e.unlock_with_app_password("1234".into()), Err(VaultError::WrongAppPassword)));
    e.unlock_with_app_password("5678".into()).unwrap();

    // The vault passphrase always works as an alternative.
    e.lock();
    e.unlock_with_vault_passphrase(PW.into(), false).unwrap();
    assert_eq!(e.status(), VaultStatus::Unlocked);

    // Not in app-password mode: change_app_password is refused.
    e.set_unlock_mode(UnlockMode::KeystoreNoPrompt, Some(PW.into()), None, false).unwrap();
    assert!(matches!(e.change_app_password(PW.into(), "9999".into()), Err(VaultError::InvalidInput { .. })));
    assert!(matches!(e.unlock_with_app_password("5678".into()), Ok(())), "already unlocked is a no-op");
    e.lock();
    assert!(matches!(e.unlock_with_app_password("5678".into()), Err(VaultError::InvalidInput { .. })));
}

#[test]
fn app_password_lock_during_unlock_wins() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = init(dir.path(), UnlockMode::KeystoreAppPassword);
    e.lock();
    let (tx, rx) = mpsc::channel();
    *st.block_load.lock().unwrap() = Some(rx);
    let e2 = e.clone();
    let t = std::thread::spawn(move || e2.unlock_with_app_password("1234".into()));
    while st.loads() == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    e.lock();
    tx.send(()).unwrap();
    assert!(matches!(t.join().unwrap(), Err(VaultError::Locked)));
    assert_eq!(e.status(), VaultStatus::Locked);
}

/// Every transition among the four configurations: which ones need the
/// vault passphrase, that a missing / wrong one changes nothing, and that the
/// keystore and the unlock path match the new mode afterwards.
#[test]
fn every_settings_transition_enforces_the_vault_passphrase_rule() {
    use UnlockMode::*;
    let modes = [Keystore, PassphraseOnly, KeystoreNoPrompt, KeystoreAppPassword];
    for from in modes {
        for to in modes {
            let dir = tempfile::tempdir().unwrap();
            let (e, st) = init(dir.path(), from);
            add_rfc(&e);
            let req = unlock_change_requirements(from, to);
            let weakening = !matches!(
                (from, to),
                (_, PassphraseOnly)
                    | (KeystoreNoPrompt, Keystore)
                    | (Keystore, Keystore)
                    | (KeystoreNoPrompt, KeystoreNoPrompt)
                    | (KeystoreAppPassword, KeystoreAppPassword)
            );
            assert_eq!(req.vault_passphrase, weakening, "{from:?} -> {to:?}");
            assert_eq!(req.new_app_password, to == KeystoreAppPassword && from != KeystoreAppPassword);
            let new_ap = req.new_app_password.then(|| "8765".to_string());
            let had_key = st.has_key();
            let loads = st.loads();
            if req.new_app_password {
                assert!(matches!(
                    e.set_unlock_mode(to, Some(PW.into()), None, false),
                    Err(VaultError::AppPasswordRequired)
                ));
            }
            if req.vault_passphrase {
                assert!(
                    matches!(e.set_unlock_mode(to, None, new_ap.clone(), false), Err(VaultError::PassphraseRequired)),
                    "{from:?} -> {to:?} without passphrase"
                );
                assert!(
                    matches!(
                        e.set_unlock_mode(to, Some("wrong passphrase".into()), new_ap.clone(), false),
                        Err(VaultError::WrongPassphrase)
                    ),
                    "{from:?} -> {to:?} with wrong passphrase"
                );
                assert_eq!(e.unlock_mode(), Some(from), "refused change leaves the mode");
                assert_eq!(st.has_key(), had_key, "refused change leaves the keystore");
                e.set_unlock_mode(to, Some(PW.into()), new_ap.clone(), false).unwrap();
            } else {
                e.set_unlock_mode(to, None, new_ap.clone(), false).unwrap();
            }
            assert_eq!(st.loads(), loads, "{from:?} -> {to:?}: no keystore read / prompt during a change");
            assert_eq!(e.unlock_mode(), Some(to));
            assert_eq!(st.has_key(), to != PassphraseOnly, "{from:?} -> {to:?} keystore entry");
            assert!(e.has_vault_passphrase());
            // Relaunch: the new mode's unlock path works.
            e.lock();
            let e = engine_with(dir.path(), &st);
            match to {
                PassphraseOnly => e.unlock_with_vault_passphrase(PW.into(), false).unwrap(),
                KeystoreAppPassword => {
                    let pw = new_ap.clone().unwrap_or_else(|| "1234".into());
                    e.unlock_with_app_password(pw).unwrap()
                }
                Keystore | KeystoreNoPrompt => {
                    let n = st.auth_requests().len();
                    e.unlock("x".into()).unwrap();
                    assert_eq!(st.auth_requests()[n], to == Keystore);
                }
            }
            assert_eq!(e.list_codes(59, None).unwrap()[0].code, "287082");
        }
    }
}

#[test]
fn require_biometric_off_needs_passphrase_on_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = init(dir.path(), UnlockMode::Keystore);
    let vid = e.vault_id().unwrap();
    e.set_unlock_mode(UnlockMode::Keystore, None, None, true).unwrap(); // strengthen
    assert!(st.key_entry(&vid).unwrap().1);
    assert!(matches!(e.set_unlock_mode(UnlockMode::Keystore, None, None, false), Err(VaultError::PassphraseRequired)));
    assert!(st.key_entry(&vid).unwrap().1);
    e.set_unlock_mode(UnlockMode::Keystore, Some(PW.into()), None, false).unwrap();
    assert!(!st.key_entry(&vid).unwrap().1);
    for m in [UnlockMode::KeystoreNoPrompt, UnlockMode::KeystoreAppPassword, UnlockMode::PassphraseOnly] {
        assert!(matches!(
            e.set_unlock_mode(m, Some(PW.into()), Some("1234".into()), true),
            Err(VaultError::InvalidInput { .. })
        ));
    }
    assert!(matches!(
        e.set_unlock_mode(UnlockMode::Keystore, Some(PW.into()), Some("1234".into()), false),
        Err(VaultError::InvalidInput { .. })
    ));
}

/// A file swapped between the unauthenticated header read and the
/// authenticated open must not let a prompting vault unlock without a prompt.
#[test]
fn unlock_refuses_mode_swapped_during_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st) = init(dir.path(), UnlockMode::KeystoreNoPrompt);
    let path = dir.path().join("vault.d2fa");
    let no_prompt_bytes = std::fs::read(&path).unwrap();
    e.set_unlock_mode(UnlockMode::Keystore, None, None, false).unwrap();
    let prompting_bytes = std::fs::read(&path).unwrap();
    e.lock();
    std::fs::write(&path, &no_prompt_bytes).unwrap();
    let (tx, rx) = mpsc::channel();
    *st.block_load.lock().unwrap() = Some(rx);
    let e2 = e.clone();
    let t = std::thread::spawn(move || e2.unlock("x".into()));
    while st.loads() == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::fs::write(&path, &prompting_bytes).unwrap();
    tx.send(()).unwrap();
    assert!(matches!(t.join().unwrap(), Err(VaultError::Conflict { .. })));
    assert_eq!(e.status(), VaultStatus::Locked);
    assert_eq!(st.auth_requests(), vec![false]);
    e.unlock("x".into()).unwrap();
    assert_eq!(st.auth_requests(), vec![false, true]);
}

/// A vault written before FLAG_NO_PROMPT existed opens through the engine and
/// still asks the adapter to authenticate.
#[test]
fn pre_no_prompt_fixture_vault_still_prompts() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st, id) = fixture_engine("v1-keystore-biometric-recovery.d2fa", dir.path(), true);
    assert_eq!(e.status(), VaultStatus::Locked);
    assert_eq!(e.vault_id(), Some(id));
    assert_eq!(e.unlock_mode(), Some(UnlockMode::Keystore));
    assert!(e.has_vault_passphrase());
    e.unlock("unlock".into()).unwrap();
    assert_eq!(st.auth_requests(), vec![true]);
    assert_eq!(e.list_codes(59, None).unwrap()[0].code, "287082");
    let a = e.list_codes(0, None).unwrap()[0].account.id.clone();
    e.export_account_uri(a, "r".into()).unwrap();
    assert_eq!(st.auth_requests(), vec![true, true]);
    // Its old recovery passphrase is now its vault passphrase.
    e.lock();
    e.unlock_with_vault_passphrase("fixture recovery passphrase".into(), false).unwrap();
}

/// A prompting vault from before the passphrase was mandatory, without a
/// slot: opens as before, reports "needs passphrase", refuses settings
/// changes until one is set; setting one re-authenticates like an export.
#[test]
fn slot_less_keystore_fixture_needs_passphrase_and_is_upgradable() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st, _) = fixture_engine("v1b-keystore-accounts.d2fa", dir.path(), false);
    assert!(!e.has_vault_passphrase(), "reported while locked");
    assert!(matches!(e.unlock_with_vault_passphrase("anything".into(), false), Err(VaultError::VaultPassphraseNotSet)));
    e.unlock("x".into()).unwrap();
    assert_eq!(st.auth_requests(), vec![true]);
    assert_eq!(e.list_codes(59, None).unwrap().len(), 3);
    for to in [UnlockMode::Keystore, UnlockMode::PassphraseOnly, UnlockMode::KeystoreNoPrompt] {
        assert!(matches!(e.set_unlock_mode(to, Some(PW.into()), None, false), Err(VaultError::VaultPassphraseNotSet)));
    }
    assert!(matches!(
        e.set_unlock_mode(UnlockMode::KeystoreAppPassword, Some(PW.into()), Some("1234".into()), false),
        Err(VaultError::VaultPassphraseNotSet)
    ));
    assert!(matches!(e.change_vault_passphrase(PW.into(), "x".repeat(8)), Err(VaultError::VaultPassphraseNotSet)));
    assert_eq!(e.unlock_mode(), Some(UnlockMode::Keystore));
    // Setting it: too short refused; cancelled OS prompt refused; then OK.
    assert!(matches!(e.set_vault_passphrase("short".into(), "r".into()), Err(VaultError::InvalidInput { .. })));
    *st.cancel_next_load.lock().unwrap() = true;
    assert!(matches!(
        e.set_vault_passphrase(PW.into(), "r".into()),
        Err(VaultError::Security { source: SecurityError::Cancelled })
    ));
    assert!(!e.has_vault_passphrase());
    e.set_vault_passphrase(PW.into(), "r".into()).unwrap();
    assert_eq!(st.auth_requests(), vec![true, true, true]);
    assert!(e.has_vault_passphrase());
    assert!(matches!(e.set_vault_passphrase(PW.into(), "r".into()), Err(VaultError::InvalidInput { .. })));
    // Now upgradable to any mode, and the passphrase unlocks.
    e.set_unlock_mode(UnlockMode::KeystoreAppPassword, Some(PW.into()), Some("1234".into()), false).unwrap();
    e.lock();
    e.unlock_with_app_password("1234".into()).unwrap();
    assert_eq!(e.list_codes(59, None).unwrap().len(), 3);
    e.lock();
    e.unlock_with_vault_passphrase(PW.into(), false).unwrap();
}

/// Slot-less no-prompt vault: setting the passphrase needs no extra prompt
/// (that mode has none), and it keeps opening without authentication.
#[test]
fn slot_less_no_prompt_fixture_sets_passphrase_without_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let (e, st, _) = fixture_engine("v1b-no-prompt.d2fa", dir.path(), false);
    assert_eq!(e.unlock_mode(), Some(UnlockMode::KeystoreNoPrompt));
    assert!(!e.has_vault_passphrase());
    e.unlock("x".into()).unwrap();
    assert_eq!(e.get_settings().unwrap().auto_lock_secs, 120);
    e.set_vault_passphrase(PW.into(), "r".into()).unwrap();
    assert_eq!(st.auth_requests(), vec![false]);
    assert!(e.has_vault_passphrase());
    e.lock();
    e.unlock("x".into()).unwrap();
    assert_eq!(st.auth_requests(), vec![false, false]);
    assert_eq!(e.list_codes(59, None).unwrap().len(), 3);
}

/// Every kind of older vault keeps opening through the engine with its mode.
#[test]
fn all_older_fixtures_open_through_the_engine() {
    for (name, mode, has_pp, bio) in [
        ("v1-keystore-plain.d2fa", UnlockMode::Keystore, false, false),
        ("v1-keystore-biometric-recovery.d2fa", UnlockMode::Keystore, true, true),
        ("v1b-keystore-accounts.d2fa", UnlockMode::Keystore, false, false),
        ("v1b-keystore-biometric.d2fa", UnlockMode::Keystore, false, true),
        ("v1b-no-prompt.d2fa", UnlockMode::KeystoreNoPrompt, false, false),
        ("v1b-no-prompt-recovery.d2fa", UnlockMode::KeystoreNoPrompt, true, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (e, st, _) = fixture_engine(name, dir.path(), bio);
        assert_eq!(e.unlock_mode(), Some(mode), "{name}");
        assert_eq!(e.has_vault_passphrase(), has_pp, "{name}");
        e.unlock("x".into()).unwrap();
        assert_eq!(st.auth_requests(), vec![mode == UnlockMode::Keystore], "{name}");
        assert!(!e.list_codes(59, None).unwrap().is_empty());
    }
    let dir = tempfile::tempdir().unwrap();
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vault-core/tests/fixtures");
    std::fs::copy(fixtures.join("v1-passphrase-only.d2fa"), dir.path().join("vault.d2fa")).unwrap();
    let (e, st) = engine(dir.path());
    assert_eq!(e.keystore_isolation(), KeystoreIsolation::UserSession, "adapter capability passed through");
    assert_eq!(e.system_authentication(), BiometricKind::None);
    assert_eq!(e.unlock_mode(), Some(UnlockMode::PassphraseOnly));
    e.unlock_with_vault_passphrase("fixture passphrase".into(), false).unwrap();
    assert_eq!(st.loads(), 0);
}
