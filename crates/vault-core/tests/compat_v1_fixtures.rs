//! Backward compatibility: vaults written by earlier builds must open
//! unchanged and keep their mode.
//!
//! `v1-*` fixtures were generated with the `d2fa` CLI from *before*
//! FLAG_NO_PROMPT existed (`init --biometric --recovery …`, `init`,
//! `init-passphrase …`, plus one `add-uri` each). `v1b-*` fixtures were
//! generated with the CLI from *before* the mandatory vault passphrase and
//! FLAG_APP_PASSWORD (`init --no-prompt [--recovery …]`, `init`,
//! `init --biometric`, with several accounts and changed settings). None of
//! them may ever be regenerated. Each `.devkey` holds the vault id and the hex
//! VMK (the CLI's insecure dev key file format).

use std::path::{Path, PathBuf};

use vault_core::crypto;
use vault_core::crypto::KdfParams;
use vault_core::format::{
    self, RecoverySlot, VaultHeader, FLAG_APP_PASSWORD, FLAG_BIOMETRIC, FLAG_NO_PROMPT, FLAG_PASSPHRASE_ONLY,
    FLAG_RECOVERY,
};
use vault_core::model::format_uuid;
use vault_core::vault::{read_header, recover_vmk};
use vault_core::{AppPasswordHash, CoreError, OtpParams, UnlockMode, VaultPayload, VaultSession};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

/// (vault id, VMK) from the CLI's dev key file.
fn devkey(name: &str) -> (String, crypto::Key32) {
    let text = std::fs::read_to_string(fixture(name)).unwrap();
    let line = text.lines().find(|l| !l.starts_with('#')).unwrap();
    let mut it = line.split_whitespace();
    let id = it.next().unwrap().to_string();
    let hex = it.next().unwrap();
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    (id, crypto::key_from_slice(&bytes).unwrap())
}

/// Copy a fixture into a temp dir (the session writes `.bak` next to it).
fn copy_to_temp(name: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("vault.d2fa");
    std::fs::copy(fixture(name), &dst).unwrap();
    (dir, dst)
}

#[test]
fn keystore_biometric_recovery_v1_vault_opens_unchanged() {
    let name = "v1-keystore-biometric-recovery.d2fa";
    let bytes = std::fs::read(fixture(name)).unwrap();
    assert_eq!(bytes[7], FLAG_RECOVERY | FLAG_BIOMETRIC, "fixture predates FLAG_NO_PROMPT");
    let (id, vmk) = devkey(&format!("{name}.devkey"));

    let (h, payload) = format::open_vault(&bytes, &vmk).unwrap();
    assert_eq!(format_uuid(&h.vault_id), id);
    assert_eq!(h.unlock_mode(), UnlockMode::Keystore);
    assert!(h.unlock_mode().authenticates_user(), "old vaults keep prompting");
    assert!(h.biometric());
    assert!(h.recovery.is_some());
    assert_eq!(payload.accounts.len(), 1);
    assert_eq!(payload.accounts[0].issuer, "ACME");
    assert_eq!(payload.accounts[0].secret, b"12345678901234567890");

    // Recovery slot (real Argon2id parameters) still unwraps the same key.
    let (_, k) = recover_vmk(&fixture(name), "fixture recovery passphrase").unwrap();
    assert_eq!(*k, *vmk);

    // Unlock through the session, write once, and the mode bits are preserved
    // (no NO_PROMPT bit appears on rewrite).
    let (_dir, path) = copy_to_temp(name);
    let mut s = VaultSession::new(&path);
    s.unlock(vmk.clone()).unwrap();
    assert_eq!(s.codes(59, None).unwrap()[0].code, "287082");
    s.add_account(&vault_core::ImportedAccount {
        issuer: "New".into(),
        label: "n".into(),
        secret: zeroize::Zeroizing::new(b"nnnnnnnnnn".to_vec()),
        params: OtpParams::default(),
        tags: vec![],
    })
    .unwrap();
    s.lock();
    let h2 = read_header(&path).unwrap();
    assert_eq!(h2.flags, FLAG_RECOVERY | FLAG_BIOMETRIC);
    assert_eq!(h2.revision, h.revision + 1);
    s.unlock(vmk).unwrap();
    assert_eq!(s.accounts().unwrap().len(), 2);
}

#[test]
fn keystore_plain_v1_vault_opens_unchanged() {
    let name = "v1-keystore-plain.d2fa";
    let bytes = std::fs::read(fixture(name)).unwrap();
    assert_eq!(bytes[7], 0);
    let (_, vmk) = devkey(&format!("{name}.devkey"));
    let (h, payload) = format::open_vault(&bytes, &vmk).unwrap();
    assert_eq!(h.unlock_mode(), UnlockMode::Keystore);
    assert!(!h.biometric() && h.recovery.is_none());
    assert_eq!(payload.accounts[0].counter, 3);
    // Tampering is still detected on old files (flag byte is AAD).
    let mut t = bytes.clone();
    t[7] |= FLAG_NO_PROMPT;
    assert_eq!(format::open_vault(&t, &vmk).unwrap_err(), vault_core::CoreError::CorruptedOrWrongKey);
}

#[test]
fn passphrase_only_v1_vault_opens_unchanged() {
    let name = "v1-passphrase-only.d2fa";
    let bytes = std::fs::read(fixture(name)).unwrap();
    assert_eq!(bytes[7], FLAG_RECOVERY | FLAG_PASSPHRASE_ONLY);
    let (h, _) = VaultHeader::parse(&bytes).unwrap();
    assert_eq!(h.unlock_mode(), UnlockMode::PassphraseOnly);
    assert!(!h.unlock_mode().uses_keystore());
    let (_, vmk) = recover_vmk(&fixture(name), "fixture passphrase").unwrap();
    let (_, payload) = format::open_vault(&bytes, &vmk).unwrap();
    assert_eq!(payload.accounts[0].issuer, "P");
}

const FAST: KdfParams = KdfParams { m_kib: 64, t_cost: 1, p_cost: 1 };

fn new_account(issuer: &str) -> vault_core::ImportedAccount {
    vault_core::ImportedAccount {
        issuer: issuer.into(),
        label: "n".into(),
        secret: zeroize::Zeroizing::new(issuer.as_bytes().repeat(10)),
        params: OtpParams::default(),
        tags: vec![],
    }
}

/// No-prompt vault without a passphrase slot (3 accounts, changed settings):
/// opens, keeps its mode across a rewrite, reports "no passphrase", and can be
/// upgraded by adding one.
#[test]
fn v1b_no_prompt_without_slot_opens_and_is_upgradable() {
    let name = "v1b-no-prompt.d2fa";
    let bytes = std::fs::read(fixture(name)).unwrap();
    assert_eq!(bytes[7], FLAG_NO_PROMPT);
    let (_, vmk) = devkey(&format!("{name}.devkey"));
    let (h, payload) = format::open_vault(&bytes, &vmk).unwrap();
    assert_eq!(h.unlock_mode(), UnlockMode::KeystoreNoPrompt);
    assert!(!h.unlock_mode().authenticates_user() && !h.unlock_mode().requires_app_password());
    assert!(h.recovery.is_none());
    assert_eq!(payload.schema_version, 1);
    assert!(payload.app_password.is_none());
    assert_eq!(payload.settings.auto_lock_secs, 120);
    assert_eq!(payload.settings.clipboard_clear_secs, 10);
    assert_eq!(payload.accounts.len(), 3);

    let (_dir, path) = copy_to_temp(name);
    let mut s = VaultSession::new(&path);
    assert!(!s.has_recovery().unwrap(), "slot-less vault reports no passphrase while locked");
    s.unlock(vmk.clone()).unwrap();
    let codes = s.codes(59, None).unwrap();
    let got: Vec<_> = codes.iter().map(|c| (c.meta.issuer.as_str(), c.code.as_str())).collect();
    assert_eq!(got, vec![("ACME", "287082"), ("Bank", "36344551"), ("Counter", "319005")]);
    // Ordinary write: mode bits and schema unchanged (older builds can still read it).
    s.add_account(&new_account("New")).unwrap();
    let (h2, p2) = format::open_vault(&std::fs::read(&path).unwrap(), &vmk).unwrap();
    assert_eq!(h2.flags, FLAG_NO_PROMPT);
    assert_eq!(p2.schema_version, 1);
    // Modes needing a slot are refused until one exists.
    assert_eq!(
        s.set_unlock_mode(UnlockMode::PassphraseOnly, false, None).unwrap_err(),
        CoreError::PassphraseSlotRequired
    );
    let ap = AppPasswordHash::create("1234", FAST).unwrap();
    assert_eq!(
        s.set_unlock_mode(UnlockMode::KeystoreAppPassword, false, Some(ap.clone())).unwrap_err(),
        CoreError::PassphraseSlotRequired
    );
    assert_eq!(read_header(&path).unwrap().flags, FLAG_NO_PROMPT, "refused changes leave the file alone");
    // Upgrade: add the vault passphrase; the VMK (keystore copy) is unchanged.
    let slot = RecoverySlot::create(&vmk, &h.vault_id, "new vault passphrase", FAST).unwrap();
    s.set_passphrase_slot(slot).unwrap();
    assert_eq!(read_header(&path).unwrap().flags, FLAG_NO_PROMPT | FLAG_RECOVERY);
    let (_, k) = recover_vmk(&path, "new vault passphrase").unwrap();
    assert_eq!(*k, *vmk);
    // Now every mode is reachable, including app password.
    s.set_unlock_mode(UnlockMode::KeystoreAppPassword, false, Some(ap)).unwrap();
    s.lock();
    let h3 = read_header(&path).unwrap();
    assert_eq!(h3.flags, FLAG_APP_PASSWORD | FLAG_RECOVERY);
    s.unlock(vmk).unwrap();
    assert_eq!(s.accounts().unwrap().len(), 4);
}

#[test]
fn v1b_no_prompt_with_slot_opens_unchanged() {
    let name = "v1b-no-prompt-recovery.d2fa";
    let bytes = std::fs::read(fixture(name)).unwrap();
    assert_eq!(bytes[7], FLAG_NO_PROMPT | FLAG_RECOVERY);
    let (_, vmk) = devkey(&format!("{name}.devkey"));
    let (h, payload) = format::open_vault(&bytes, &vmk).unwrap();
    assert_eq!(h.unlock_mode(), UnlockMode::KeystoreNoPrompt);
    assert_eq!(payload.accounts[0].secret, b"12345678901234567890");
    let (_, k) = recover_vmk(&fixture(name), "fixture no-prompt recovery").unwrap();
    assert_eq!(*k, *vmk);
}

/// Prompting keystore vault without a slot and several accounts (the shape
/// of the user's real vault): opens, prompts, keeps its flags on rewrite.
#[test]
fn v1b_keystore_without_slot_with_accounts_opens_unchanged() {
    for (name, flags) in [("v1b-keystore-accounts.d2fa", 0), ("v1b-keystore-biometric.d2fa", FLAG_BIOMETRIC)] {
        let bytes = std::fs::read(fixture(name)).unwrap();
        assert_eq!(bytes[7], flags, "{name}");
        let (id, vmk) = devkey(&format!("{name}.devkey"));
        let (h, _) = format::open_vault(&bytes, &vmk).unwrap();
        assert_eq!(format_uuid(&h.vault_id), id);
        assert_eq!(h.unlock_mode(), UnlockMode::Keystore);
        assert!(h.unlock_mode().authenticates_user());
        assert_eq!(h.biometric(), flags == FLAG_BIOMETRIC);
        assert!(h.recovery.is_none());
        assert_eq!(recover_vmk(&fixture(name), "anything").unwrap_err(), CoreError::NoRecovery);

        let (_dir, path) = copy_to_temp(name);
        let mut s = VaultSession::new(&path);
        s.unlock(vmk.clone()).unwrap();
        if name == "v1b-keystore-accounts.d2fa" {
            let codes = s.codes(59, None).unwrap();
            let got: Vec<_> = codes.iter().map(|c| c.code.as_str()).collect();
            assert_eq!(got, vec!["287082", "996554", "YXMXJ"]);
        }
        s.add_account(&new_account("Z")).unwrap();
        let (h2, p2) = format::open_vault(&std::fs::read(&path).unwrap(), &vmk).unwrap();
        assert_eq!(h2.flags, flags);
        assert_eq!(p2.schema_version, VaultPayload::SCHEMA_VERSION);
        // Adding the passphrase keeps the mode bits.
        s.set_passphrase_slot(RecoverySlot::create(&vmk, &h.vault_id, "pp", FAST).unwrap()).unwrap();
        assert_eq!(read_header(&path).unwrap().flags, flags | FLAG_RECOVERY);
    }
}
