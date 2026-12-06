//! Where the vault lives, which keyring attribute holds its key, and the
//! app's own (non-vault) preferences.
//!
//! Overrides, for development and tests so a real vault is never touched:
//!   * `--vault-dir PATH` / `D2FA_VAULT_DIR`
//!   * `--keystore-service NAME` / `D2FA_KEYSTORE_SERVICE`
//!
//! Command-line arguments win over the environment.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const APP_ID: &str = "local.desktop2fa.Desktop2FA";
pub const DEFAULT_KEYSTORE_SERVICE: &str = "local.desktop2fa.app.vault-key";
pub const VAULT_FILE_NAME: &str = "vault.d2fa";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub vault_dir: PathBuf,
    pub keystore_service: String,
    /// Either value came from an override (shown in the UI; the app then runs
    /// as a separate, non-unique instance).
    pub is_overridden: bool,
    /// `--background`: start without showing the window (autostart).
    pub start_hidden: bool,
    /// Debug builds only: save PNG snapshots of the window into this directory.
    pub debug_snapshot_dir: Option<PathBuf>,
}

impl AppConfig {
    pub fn vault_path(&self) -> PathBuf {
        self.vault_dir.join(VAULT_FILE_NAME)
    }

    pub fn default_vault_dir() -> PathBuf {
        gtk::glib::user_data_dir().join("desktop2fa")
    }

    /// `args` excludes the program name. Unknown arguments are returned so they
    /// can be reported.
    pub fn resolve(args: &[String], env: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut dir = None;
        let mut service = None;
        let mut start_hidden = false;
        let mut snapshot = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut value = |name: &str| {
                it.next().filter(|v| !v.is_empty()).cloned().ok_or_else(|| format!("{name} needs a value"))
            };
            match a.as_str() {
                "--vault-dir" => dir = Some(value("--vault-dir")?),
                "--keystore-service" => service = Some(value("--keystore-service")?),
                "--background" => start_hidden = true,
                "--debug-snapshot" => snapshot = Some(PathBuf::from(value("--debug-snapshot")?)),
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        let nonempty = |k: &str| env(k).filter(|v| !v.is_empty());
        let dir = dir.or_else(|| nonempty("D2FA_VAULT_DIR"));
        let service = service.or_else(|| nonempty("D2FA_KEYSTORE_SERVICE"));
        let is_overridden = dir.is_some() || service.is_some();
        if snapshot.is_some() && (!cfg!(debug_assertions) || dir.is_none()) {
            return Err("--debug-snapshot needs a debug build and an explicit --vault-dir".into());
        }
        Ok(Self {
            vault_dir: dir.map(|d| expand_tilde(&d)).unwrap_or_else(Self::default_vault_dir),
            keystore_service: service.unwrap_or_else(|| DEFAULT_KEYSTORE_SERVICE.into()),
            is_overridden,
            start_hidden,
            debug_snapshot_dir: snapshot,
        })
    }

    /// Create the vault directory (0700) or tighten its permissions.
    pub fn prepare_vault_dir(&self) -> io::Result<()> {
        match fs::metadata(&self.vault_dir) {
            Ok(m) if !m.is_dir() => {
                Err(io::Error::new(io::ErrorKind::AlreadyExists, "the vault path exists and is not a folder"))
            }
            Ok(_) => fs::set_permissions(&self.vault_dir, fs::Permissions::from_mode(0o700)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&self.vault_dir)?;
                fs::set_permissions(&self.vault_dir, fs::Permissions::from_mode(0o700))
            }
            Err(e) => Err(e),
        }
    }
}

fn expand_tilde(p: &str) -> PathBuf {
    match p.strip_prefix("~/") {
        Some(rest) => gtk::glib::home_dir().join(rest),
        None => PathBuf::from(p),
    }
}

// ----- app preferences (not secret; not in the vault) -----------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preferences {
    /// Quit when the window is closed (default: keep running in the top bar).
    pub quit_on_close: bool,
}

impl Preferences {
    fn file(cfg: &AppConfig) -> PathBuf {
        if cfg.is_overridden {
            cfg.vault_dir.join("preferences.ini")
        } else {
            gtk::glib::user_config_dir().join("desktop2fa").join("preferences.ini")
        }
    }

    pub fn load(cfg: &AppConfig) -> Self {
        let kf = gtk::glib::KeyFile::new();
        if kf.load_from_file(Self::file(cfg), gtk::glib::KeyFileFlags::NONE).is_err() {
            return Self::default();
        }
        Self { quit_on_close: kf.boolean("app", "quit-on-close").unwrap_or(false) }
    }

    pub fn save(&self, cfg: &AppConfig) -> io::Result<()> {
        let kf = gtk::glib::KeyFile::new();
        kf.set_boolean("app", "quit-on-close", self.quit_on_close);
        let path = Self::file(cfg);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        kf.save_to_file(&path).map_err(io::Error::other)
    }
}

// ----- start at login (XDG autostart) ------------------------------------------------

fn autostart_file() -> PathBuf {
    gtk::glib::user_config_dir().join("autostart").join(format!("{APP_ID}.desktop"))
}

pub fn autostart_enabled() -> bool {
    autostart_file().exists()
}

pub fn set_autostart(enabled: bool) -> io::Result<()> {
    let path = autostart_file();
    if !enabled {
        return match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let exe = std::env::current_exe()?;
    let entry = autostart_entry(&exe);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, entry)
}

fn autostart_entry(exe: &Path) -> String {
    // Desktop-entry Exec quoting: wrap in double quotes, escape `"`, `` ` ``, `$` and `\`.
    let mut quoted = String::from("\"");
    for c in exe.to_string_lossy().chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    format!(
        "[Desktop Entry]\nType=Application\nName=Desktop 2FA\nComment=Two-factor codes\n\
         Exec={quoted} --background\nIcon={APP_ID}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_without_overrides() {
        let c = AppConfig::resolve(&[], |_| None).unwrap();
        assert!(!c.is_overridden);
        assert_eq!(c.keystore_service, DEFAULT_KEYSTORE_SERVICE);
        assert!(c.vault_path().ends_with("desktop2fa/vault.d2fa"));
    }

    #[test]
    fn args_win_over_env() {
        let env = |k: &str| match k {
            "D2FA_VAULT_DIR" => Some("/env/dir".to_string()),
            "D2FA_KEYSTORE_SERVICE" => Some("env.service".to_string()),
            _ => None,
        };
        let c = AppConfig::resolve(&args(&["--vault-dir", "/arg/dir"]), env).unwrap();
        assert_eq!(c.vault_dir, PathBuf::from("/arg/dir"));
        assert_eq!(c.keystore_service, "env.service");
        assert!(c.is_overridden);
    }

    #[test]
    fn rejects_bad_args() {
        assert!(AppConfig::resolve(&args(&["--vault-dir"]), |_| None).is_err());
        assert!(AppConfig::resolve(&args(&["--nope"]), |_| None).is_err());
        assert!(AppConfig::resolve(&args(&["--debug-snapshot", "/tmp/x"]), |_| None).is_err());
        assert!(AppConfig::resolve(&args(&["--background"]), |_| None).unwrap().start_hidden);
    }

    #[test]
    fn vault_dir_is_private() {
        let t = tempfile::tempdir().unwrap();
        let cfg = AppConfig {
            vault_dir: t.path().join("v"),
            keystore_service: "x".into(),
            is_overridden: true,
            start_hidden: false,
            debug_snapshot_dir: None,
        };
        cfg.prepare_vault_dir().unwrap();
        assert_eq!(fs::metadata(&cfg.vault_dir).unwrap().permissions().mode() & 0o777, 0o700);
        fs::set_permissions(&cfg.vault_dir, fs::Permissions::from_mode(0o755)).unwrap();
        cfg.prepare_vault_dir().unwrap();
        assert_eq!(fs::metadata(&cfg.vault_dir).unwrap().permissions().mode() & 0o777, 0o700);

        let p = Preferences { quit_on_close: true };
        p.save(&cfg).unwrap();
        assert_eq!(Preferences::load(&cfg), p);
    }

    #[test]
    fn autostart_exec_is_quoted() {
        let e = autostart_entry(Path::new("/opt/my apps/desk\"top$2fa"));
        assert!(e.contains("Exec=\"/opt/my apps/desk\\\"top\\$2fa\" --background\n"), "{e}");
    }
}
