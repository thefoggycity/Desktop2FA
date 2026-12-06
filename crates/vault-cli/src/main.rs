//! `d2fa` — headless Desktop 2FA CLI for tests and manual verification.
//!
//! WARNING: uses `InsecureFileSecurity`, a DEV-ONLY mock `PlatformSecurity`
//! that stores the Vault Master Key in plain hex in `<vault>.devkey` next to
//! the vault. Anyone who can read that file can decrypt the vault. Never use
//! this for real secrets; the native apps use the OS keystore instead.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use vault_ffi::{
    AccountPatch, BiometricKind, HashAlgorithmDto, KeystoreIsolation, ManualAccountInput, OtpTypeDto, PlatformSecurity,
    SecurityError, UnlockMode, VaultEngine, VaultError, VaultSettingsDto, VaultStatus,
};

// ---------------------------------------------------------------------------
// Insecure dev-only PlatformSecurity
// ---------------------------------------------------------------------------

/// DEV ONLY / INSECURE: keeps the VMK in a plaintext hex file.
struct InsecureFileSecurity {
    key_path: PathBuf,
}

impl InsecureFileSecurity {
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn unhex(s: &str) -> Option<Vec<u8>> {
        let s = s.trim();
        if !s.len().is_multiple_of(2) {
            return None;
        }
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
    }
}

impl PlatformSecurity for InsecureFileSecurity {
    fn store_master_key(&self, vault_id: String, key: Vec<u8>, require_biometric: bool) -> Result<(), SecurityError> {
        let body = format!(
            "# INSECURE DEV-ONLY KEY FILE (d2fa CLI mock keystore). Do not use for real secrets.\n{vault_id} {} {}\n",
            Self::hex(&key),
            require_biometric
        );
        write_private(&self.key_path, body.as_bytes()).map_err(|e| SecurityError::Unavailable { detail: e.to_string() })
    }

    fn load_master_key(
        &self,
        vault_id: String,
        prompt_reason: String,
        authenticate_user: bool,
    ) -> Result<Vec<u8>, SecurityError> {
        if authenticate_user {
            eprintln!("[mock keystore] auth prompt: {prompt_reason}");
        } else {
            eprintln!("[mock keystore] reading key without system authentication");
        }
        let text = std::fs::read_to_string(&self.key_path).map_err(|_| SecurityError::NotFound)?;
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let mut it = line.split_whitespace();
            if it.next() == Some(vault_id.as_str()) {
                return it
                    .next()
                    .and_then(Self::unhex)
                    .ok_or(SecurityError::Unavailable { detail: "bad key file".into() });
            }
        }
        Err(SecurityError::NotFound)
    }

    fn delete_master_key(&self, _vault_id: String) -> Result<(), SecurityError> {
        match std::fs::remove_file(&self.key_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(SecurityError::NotFound),
            Err(e) => Err(SecurityError::Unavailable { detail: e.to_string() }),
        }
    }

    fn biometric_available(&self) -> BiometricKind {
        BiometricKind::None
    }

    /// A plaintext file next to the vault: any process of the user can read it.
    fn keystore_isolation(&self) -> KeystoreIsolation {
        KeystoreIsolation::UserSession
    }

    fn copy_concealed(&self, text: String, clear_after_secs: u32) -> Result<(), SecurityError> {
        // No clipboard in the CLI: print to stdout.
        println!("{text}");
        eprintln!("[mock clipboard] (would clear after {clear_after_secs}s)");
        Ok(())
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

// ---------------------------------------------------------------------------
// Argument handling
// ---------------------------------------------------------------------------

const USAGE: &str = "\
d2fa - Desktop 2FA headless CLI (DEV/TEST ONLY: uses an insecure plaintext key file)

USAGE: d2fa [--vault PATH] [--passphrase P] [--app-password A] <command> [args]

Unlock model: every vault has a vault passphrase (mandatory, always unlocks).
Optionally the vault key is also kept in the (mock) system keystore, opened
with no prompt, after system authentication, or after an app password.

Global:
  --vault PATH          vault file (default: ./vault.d2fa; env D2FA_VAULT)
  --passphrase P        the vault passphrase (env D2FA_PASSPHRASE): the new one for `init`,
                        else the current one (unlocks any vault; authorises settings changes)
  --app-password A      app password (env D2FA_APP_PASSWORD) for app-password vaults

Commands:
  status                                  status, unlock mode, whether a vault passphrase is set
  init --passphrase P [--no-keychain] [--auth system|app-password|none] [--biometric]
                                          create a vault. Default: keychain on, --auth system.
                                          --auth app-password needs --app-password A (>= 4 chars);
                                          the passphrase needs >= 8 chars
  set-mode passphrase-only|system|app-password|no-prompt [--new-app-password A] [--biometric]
                                          change the unlock mode. Weakening changes (keychain on,
                                          prompt off, switching system/app password, setting an
                                          app password) need --passphrase (current); keychain off
                                          and no-prompt -> system need nothing extra
  set-passphrase NEW                      set the vault passphrase of an old vault that has none
  change-passphrase NEW                   change it (current one via --passphrase)
  change-app-password NEW                 change the app password (needs --passphrase)
  list [QUERY] [--at UNIX]                show codes
  add-uri URI                             import otpauth:// or otpauth-migration:// URI
  add --issuer I --label L --secret B32 [--type totp|hotp|steam]
      [--algo sha1|sha224|sha256|sha384|sha512] [--digits N] [--period S] [--counter C] [--tag T]...
  import FILE [--password PW]             import 2FAS backup / URI list (non-duplicates)
  copy ID                                 \"copy\" code (printed; advances HOTP counter)
  export-uri ID                           print otpauth:// URI (re-auth per mode: keystore prompt,
                                          --app-password, or --passphrase)
  update ID [--issuer I] [--label L] [--pin|--unpin] [--tag T]...
  delete ID
  reorder ID...
  settings [--auto-lock S] [--clipboard-clear S] [--lock-on-sleep true|false]
  backup-export FILE --backup-pass P
  backup-import FILE --backup-pass P
  recover [--rebind]                      unlock with --passphrase (optionally re-save the key
                                          in the keystore)
  reset --yes                             delete vault and key

IDs may be abbreviated to a unique prefix.";

struct Args {
    rest: Vec<String>,
}

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        if let Some(i) = self.rest.iter().position(|a| a == name) {
            self.rest.remove(i);
            true
        } else {
            false
        }
    }
    fn opt(&mut self, name: &str) -> Result<Option<String>, String> {
        if let Some(i) = self.rest.iter().position(|a| a == name) {
            if i + 1 >= self.rest.len() {
                return Err(format!("{name} needs a value"));
            }
            let v = self.rest.remove(i + 1);
            self.rest.remove(i);
            Ok(Some(v))
        } else {
            Ok(None)
        }
    }
    fn opts(&mut self, name: &str) -> Result<Vec<String>, String> {
        let mut v = Vec::new();
        while let Some(x) = self.opt(name)? {
            v.push(x);
        }
        Ok(v)
    }
    fn positional(&mut self, what: &str) -> Result<String, String> {
        if self.rest.is_empty() {
            Err(format!("missing {what}"))
        } else {
            Ok(self.rest.remove(0))
        }
    }
}

fn now() -> u64 {
    vault_ffi::vault_core::unix_now()
}

struct Ctx {
    engine: Arc<VaultEngine>,
    passphrase: Option<String>,
    app_password: Option<String>,
}

impl Ctx {
    fn ensure_unlocked(&self) -> Result<(), String> {
        match self.engine.status() {
            VaultStatus::Unlocked => Ok(()),
            VaultStatus::Uninitialized => Err("vault not initialized (run `d2fa init`)".into()),
            VaultStatus::Locked => match (self.engine.unlock_mode(), &self.app_password, &self.passphrase) {
                (Some(UnlockMode::KeystoreAppPassword), Some(a), _) => {
                    self.engine.unlock_with_app_password(a.clone()).map_err(err)
                }
                (Some(UnlockMode::PassphraseOnly | UnlockMode::KeystoreAppPassword), None, Some(p)) => {
                    self.engine.unlock_with_vault_passphrase(p.clone(), false).map_err(err)
                }
                (Some(UnlockMode::PassphraseOnly), _, None) => {
                    Err("passphrase-only vault: pass --passphrase or set D2FA_PASSPHRASE".into())
                }
                (Some(UnlockMode::KeystoreAppPassword), None, None) => {
                    Err("app-password vault: pass --app-password (or --passphrase)".into())
                }
                _ => self.engine.unlock("unlock vault (d2fa CLI)".into()).map_err(err),
            },
        }
    }

    fn resolve_id(&self, prefix: &str) -> Result<String, String> {
        let all = self.engine.list_codes(now(), None).map_err(err)?;
        let m: Vec<_> = all.iter().filter(|c| c.account.id.starts_with(&prefix.to_lowercase())).collect();
        match m.len() {
            1 => Ok(m[0].account.id.clone()),
            0 => Err(format!("no account with id {prefix}")),
            _ => Err(format!("id prefix {prefix} is ambiguous")),
        }
    }
}

fn warn_keystore(engine: &VaultEngine) {
    if engine.keystore_isolation() == KeystoreIsolation::UserSession {
        eprintln!("WARNING: this keystore lets any program running as you read the vault key;");
        eprintln!("         it is less secure against malware running under your account.");
    }
}

fn parse_mode(s: &str) -> Result<UnlockMode, String> {
    Ok(match s {
        "passphrase-only" | "passphrase" | "no-keychain" => UnlockMode::PassphraseOnly,
        "system" | "keystore" => UnlockMode::Keystore,
        "app-password" => UnlockMode::KeystoreAppPassword,
        "no-prompt" | "none" | "keystore-no-prompt" => UnlockMode::KeystoreNoPrompt,
        m => return Err(format!("unknown mode {m}")),
    })
}

fn err(e: VaultError) -> String {
    format!("{e} [{e:?}]")
}

fn parse_type(s: &str) -> Result<OtpTypeDto, String> {
    Ok(match s.to_ascii_lowercase().as_str() {
        "totp" => OtpTypeDto::Totp,
        "hotp" => OtpTypeDto::Hotp,
        "steam" => OtpTypeDto::Steam,
        _ => return Err(format!("unknown type {s}")),
    })
}

fn parse_algo(s: &str) -> Result<HashAlgorithmDto, String> {
    Ok(match s.to_ascii_lowercase().replace('-', "").as_str() {
        "sha1" => HashAlgorithmDto::Sha1,
        "sha224" => HashAlgorithmDto::Sha224,
        "sha256" => HashAlgorithmDto::Sha256,
        "sha384" => HashAlgorithmDto::Sha384,
        "sha512" => HashAlgorithmDto::Sha512,
        _ => return Err(format!("unknown algorithm {s}")),
    })
}

fn num<T: std::str::FromStr>(v: Option<String>, name: &str, default: T) -> Result<T, String> {
    match v {
        None => Ok(default),
        Some(s) => s.parse().map_err(|_| format!("{name}: not a number")),
    }
}

fn run(argv: Vec<String>) -> Result<(), String> {
    let mut a = Args { rest: argv };
    if a.rest.is_empty() || a.flag("--help") || a.flag("-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let vault = a.opt("--vault")?.or_else(|| std::env::var("D2FA_VAULT").ok()).unwrap_or_else(|| "vault.d2fa".into());
    let passphrase = a.opt("--passphrase")?.or_else(|| std::env::var("D2FA_PASSPHRASE").ok());
    let app_password = a.opt("--app-password")?.or_else(|| std::env::var("D2FA_APP_PASSWORD").ok());
    let vault_path = PathBuf::from(&vault);
    let mut key_path = vault_path.clone().into_os_string();
    key_path.push(".devkey");
    let security = InsecureFileSecurity { key_path: PathBuf::from(key_path) };
    let engine = VaultEngine::new(vault, Box::new(security)).map_err(err)?;
    let ctx = Ctx { engine: engine.clone(), passphrase, app_password };
    let cmd = a.positional("command")?;

    match cmd.as_str() {
        "status" => {
            println!("status: {:?}", engine.status());
            println!("unlock mode: {:?}", engine.unlock_mode());
            println!("vault id: {}", engine.vault_id().unwrap_or_else(|| "-".into()));
            let set = engine.has_vault_passphrase();
            println!("vault passphrase: {}", if set { "set" } else { "NOT SET (run set-passphrase)" });
        }
        "init" => {
            let no_keychain = a.flag("--no-keychain");
            let auth = a.opt("--auth")?.unwrap_or_else(|| "system".into());
            let bio = a.flag("--biometric");
            let p = ctx.passphrase.clone().ok_or("init needs --passphrase (the new vault passphrase)")?;
            let mode = if no_keychain {
                UnlockMode::PassphraseOnly
            } else {
                match auth.as_str() {
                    "system" => UnlockMode::Keystore,
                    "app-password" => UnlockMode::KeystoreAppPassword,
                    "none" => UnlockMode::KeystoreNoPrompt,
                    o => return Err(format!("unknown --auth {o} (system, app-password, none)")),
                }
            };
            let ap = if mode == UnlockMode::KeystoreAppPassword { ctx.app_password.clone() } else { None };
            eprintln!("WARNING: dev CLI stores the master key in plaintext next to the vault (.devkey).");
            if mode != UnlockMode::PassphraseOnly {
                warn_keystore(&engine);
            }
            engine.initialize(mode, p, ap, bio).map_err(err)?;
            println!("initialized {} ({mode:?})", engine.vault_id().unwrap_or_default());
        }
        "set-mode" => {
            let mode = parse_mode(&a.positional("mode")?)?;
            let new_ap = a.opt("--new-app-password")?;
            let bio = a.flag("--biometric");
            ctx.ensure_unlocked()?;
            if mode != UnlockMode::PassphraseOnly {
                warn_keystore(&engine);
            }
            engine.set_unlock_mode(mode, ctx.passphrase.clone(), new_ap, bio).map_err(err)?;
            println!("unlock mode: {:?}", engine.unlock_mode());
        }
        "set-passphrase" => {
            let p = a.positional("passphrase")?;
            ctx.ensure_unlocked()?;
            engine.set_vault_passphrase(p, "set the vault passphrase (d2fa CLI)".into()).map_err(err)?;
            println!("vault passphrase set");
        }
        "change-passphrase" => {
            let p = a.positional("new passphrase")?;
            let cur = ctx.passphrase.clone().ok_or("--passphrase (current) required")?;
            ctx.ensure_unlocked()?;
            engine.change_vault_passphrase(cur, p).map_err(err)?;
            println!("vault passphrase changed");
        }
        "change-app-password" => {
            let new = a.positional("new app password")?;
            let cur = ctx.passphrase.clone().ok_or("--passphrase (vault passphrase) required")?;
            ctx.ensure_unlocked()?;
            engine.change_app_password(cur, new).map_err(err)?;
            println!("app password changed");
        }
        "list" => {
            let at = num(a.opt("--at")?, "--at", now())?;
            let q = a.rest.first().cloned();
            ctx.ensure_unlocked()?;
            for c in engine.list_codes(at, q).map_err(err)? {
                let ttl = if c.account.otp_type == OtpTypeDto::Hotp {
                    format!("hotp#{}", c.account.counter)
                } else {
                    format!("{:>2}s", c.remaining_secs)
                };
                let next = c.next_code.map(|n| format!(" (next {n})")).unwrap_or_default();
                println!(
                    "{}  {:<10} {:<6} {:<20} {:<28} {:?}/{:?}{}{}",
                    &c.account.id[..8],
                    c.code,
                    ttl,
                    c.account.issuer,
                    c.account.label,
                    c.account.otp_type,
                    c.account.algorithm,
                    if c.account.pinned { " [pinned]" } else { "" },
                    next
                );
            }
        }
        "add-uri" => {
            let uri = a.positional("URI")?;
            ctx.ensure_unlocked()?;
            for s in engine.import_uri(uri).map_err(err)? {
                println!("added {} {} / {}", s.id, s.issuer, s.label);
            }
        }
        "add" => {
            let input = ManualAccountInput {
                issuer: a.opt("--issuer")?.unwrap_or_default(),
                label: a.opt("--label")?.unwrap_or_default(),
                base32_secret: a.opt("--secret")?.ok_or("--secret required")?,
                otp_type: parse_type(&a.opt("--type")?.unwrap_or_else(|| "totp".into()))?,
                algorithm: parse_algo(&a.opt("--algo")?.unwrap_or_else(|| "sha1".into()))?,
                digits: num(a.opt("--digits")?, "--digits", 6)?,
                period: num(a.opt("--period")?, "--period", 30)?,
                counter: num(a.opt("--counter")?, "--counter", 0)?,
                tags: a.opts("--tag")?,
            };
            ctx.ensure_unlocked()?;
            let s = engine.add_manual(input).map_err(err)?;
            println!("added {} {} / {}", s.id, s.issuer, s.label);
        }
        "import" => {
            let file = a.positional("FILE")?;
            let pw = a.opt("--password")?;
            let content = std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
            ctx.ensure_unlocked()?;
            let cands = engine.stage_import(content, pw).map_err(err)?;
            for c in &cands {
                println!(
                    "  [{}] {} / {} {:?} {:?} {}d {}s{}",
                    c.index,
                    c.issuer,
                    c.label,
                    c.otp_type,
                    c.algorithm,
                    c.digits,
                    c.period,
                    if c.duplicate { "  (duplicate, skipped)" } else { "" }
                );
            }
            let idx: Vec<u32> = cands.iter().filter(|c| !c.duplicate).map(|c| c.index).collect();
            let n = if idx.is_empty() {
                engine.cancel_import();
                0
            } else {
                engine.commit_import(idx).map_err(err)?
            };
            println!("imported {n} of {} entries", cands.len());
        }
        "copy" => {
            let id = a.positional("ID")?;
            ctx.ensure_unlocked()?;
            let id = ctx.resolve_id(&id)?;
            engine.copy_code(id, now()).map_err(err)?;
        }
        "export-uri" => {
            let id = a.positional("ID")?;
            ctx.ensure_unlocked()?;
            let id = ctx.resolve_id(&id)?;
            let uri = match (engine.unlock_mode(), &ctx.app_password, &ctx.passphrase) {
                (Some(UnlockMode::KeystoreAppPassword), Some(ap), _) => {
                    engine.export_account_uri_with_app_password(id, ap.clone()).map_err(err)?
                }
                (Some(UnlockMode::PassphraseOnly | UnlockMode::KeystoreAppPassword), _, Some(p)) => {
                    engine.export_account_uri_with_passphrase(id, p.clone()).map_err(err)?
                }
                _ => engine.export_account_uri(id, "reveal secret (d2fa CLI)".into()).map_err(err)?,
            };
            println!("{uri}");
        }
        "update" => {
            let id = a.positional("ID")?;
            let patch = AccountPatch {
                issuer: a.opt("--issuer")?,
                label: a.opt("--label")?,
                pinned: if a.flag("--pin") {
                    Some(true)
                } else if a.flag("--unpin") {
                    Some(false)
                } else {
                    None
                },
                sort_order: None,
                tags: {
                    let t = a.opts("--tag")?;
                    (!t.is_empty()).then_some(t)
                },
            };
            ctx.ensure_unlocked()?;
            let id = ctx.resolve_id(&id)?;
            let s = engine.update_account(id, patch).map_err(err)?;
            println!("updated {} {} / {}", s.id, s.issuer, s.label);
        }
        "delete" => {
            let id = a.positional("ID")?;
            ctx.ensure_unlocked()?;
            let id = ctx.resolve_id(&id)?;
            engine.delete_account(id.clone()).map_err(err)?;
            println!("deleted {id}");
        }
        "reorder" => {
            ctx.ensure_unlocked()?;
            let ids = a.rest.iter().map(|p| ctx.resolve_id(p)).collect::<Result<Vec<_>, _>>()?;
            engine.reorder_accounts(ids).map_err(err)?;
            println!("reordered");
        }
        "settings" => {
            ctx.ensure_unlocked()?;
            let mut s = engine.get_settings().map_err(err)?;
            let al = a.opt("--auto-lock")?;
            let cc = a.opt("--clipboard-clear")?;
            let ls = a.opt("--lock-on-sleep")?;
            if al.is_some() || cc.is_some() || ls.is_some() {
                s = VaultSettingsDto {
                    auto_lock_secs: num(al, "--auto-lock", s.auto_lock_secs)?,
                    clipboard_clear_secs: num(cc, "--clipboard-clear", s.clipboard_clear_secs)?,
                    lock_on_sleep: num(ls, "--lock-on-sleep", s.lock_on_sleep)?,
                };
                engine.update_settings(s.clone()).map_err(err)?;
            }
            println!("{s:?}");
        }
        "backup-export" => {
            let file = a.positional("FILE")?;
            let p = a.opt("--backup-pass")?.ok_or("--backup-pass required")?;
            ctx.ensure_unlocked()?;
            let blob = engine.export_encrypted_backup(p).map_err(err)?;
            write_private(Path::new(&file), &blob).map_err(|e| e.to_string())?;
            println!("wrote {} bytes to {file}", blob.len());
        }
        "backup-import" => {
            let file = a.positional("FILE")?;
            let p = a.opt("--backup-pass")?.ok_or("--backup-pass required")?;
            let blob = std::fs::read(&file).map_err(|e| format!("{file}: {e}"))?;
            ctx.ensure_unlocked()?;
            let n = engine.import_encrypted_backup(blob, p).map_err(err)?;
            println!("imported {n} accounts");
        }
        "recover" => {
            let rebind = a.flag("--rebind");
            let p = ctx.passphrase.clone().ok_or("--passphrase required")?;
            engine.unlock_with_vault_passphrase(p, rebind).map_err(err)?;
            println!("unlocked with passphrase{}", if rebind { "; keystore entry rebound" } else { "" });
        }
        "reset" => {
            if !a.flag("--yes") {
                return Err("refusing to reset without --yes".into());
            }
            engine.reset().map_err(err)?;
            println!("vault and key deleted");
        }
        other => return Err(format!("unknown command {other}\n\n{USAGE}")),
    }
    if !a.rest.is_empty() && !matches!(cmd.as_str(), "list" | "reorder") {
        eprintln!("warning: ignored arguments: {:?}", a.rest);
    }
    engine.lock();
    Ok(())
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
