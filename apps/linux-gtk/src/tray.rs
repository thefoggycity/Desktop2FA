//! Top-bar indicator (StatusNotifierItem; on Ubuntu shown by the built-in
//! AppIndicator extension). Its menu is the quick list, like the macOS menu
//! bar panel: one entry per account with the current code; clicking one
//! copies it.
//!
//! The indicator runs on ksni's own thread and reads codes directly from the
//! (thread-safe) engine; commands go to the main loop through a channel.
//!
//! Accounts are only put into the menu for `LIVE_SECS` after the menu was
//! opened (the host calls AboutToShow on every open, but never says when it
//! closed), and codes are refreshed every second meanwhile. Outside that
//! window the menu offers just "Open Desktop 2FA", so codes aren't broadcast
//! on the session bus needlessly. (Labels are plain text: the GNOME host
//! doesn't support markup, so codes can't be bold or monospace.)

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use ksni::blocking::TrayMethods;
use ksni::menu::{MenuItem, StandardItem};
use vault_ffi::{AccountCodeView, OtpTypeDto, VaultEngine, VaultStatus};

use crate::app::now_unix;
use crate::text;

const LIVE_SECS: u64 = 30;
const MAX_ACCOUNTS: usize = 30;

/// Commands for the main loop. `Option<String>` is the XDG activation token
/// the tray host gave us (lets the window take focus on Wayland).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayCommand {
    Copy(String, Option<String>),
    Unlock(Option<String>),
    Open(Option<String>),
    Lock(Option<String>),
    Quit(Option<String>),
}

pub struct Indicator {
    tx: async_channel::Sender<TrayCommand>,
    icon: String,
    engine: Arc<VaultEngine>,
    /// Unix time until which codes are shown (set when the menu opens).
    live_until: Arc<AtomicU64>,
    /// Whether a tray host is listening (closing the window only hides it then).
    available: Arc<AtomicBool>,
}

impl Indicator {
    fn send(&self, c: TrayCommand) {
        let _ = self.tx.send_blocking(c);
    }
}

fn token() -> Option<String> {
    ksni::current_xdg_activation_token()
}

/// Menu labels treat `_` as a mnemonic marker; double it to show it literally.
fn escape(s: &str) -> String {
    s.replace('_', "__")
}

/// "123 456   GitHub · me@example.com   (12 s)". No "next code" hint here
/// (only the main window shows it), as on macOS.
pub fn entry_label(c: &AccountCodeView) -> String {
    let a = &c.account;
    let mut name = text::account_title(a);
    if let Some(sub) = text::account_subtitle(a) {
        name = format!("{name} · {sub}");
    }
    let code = text::grouped_code(&c.code);
    let time = if a.otp_type == OtpTypeDto::Hotp { String::new() } else { format!("   ({} s)", c.remaining_secs) };
    escape(&format!("{code}   {name}{time}"))
}

fn item(label: impl Into<String>, f: impl Fn(&mut Indicator) + Send + 'static) -> MenuItem<Indicator> {
    StandardItem { label: label.into(), activate: Box::new(f), ..Default::default() }.into()
}

impl ksni::Tray for Indicator {
    fn id(&self) -> String {
        "desktop2fa".into()
    }
    fn title(&self) -> String {
        "Desktop 2FA".into()
    }
    fn icon_name(&self) -> String {
        self.icon.clone()
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        let state = if self.engine.status() == VaultStatus::Unlocked { "Unlocked" } else { "Locked" };
        ksni::ToolTip { title: "Desktop 2FA".into(), description: state.into(), ..Default::default() }
    }
    /// Double click (Ubuntu's extension) or left click (other hosts).
    fn activate(&mut self, _x: i32, _y: i32) {
        self.send(TrayCommand::Open(token()));
    }
    fn menu_about_to_show(&mut self) {
        self.live_until.store(now_unix() + LIVE_SECS, Ordering::SeqCst);
    }
    fn watcher_online(&self) {
        self.available.store(true, Ordering::SeqCst);
    }
    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        self.available.store(false, Ordering::SeqCst);
        true // keep the service; the host may come back
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        let now = now_unix();
        let status = self.engine.status();
        let mut items = Vec::new();
        match status {
            VaultStatus::Uninitialized => {
                items.push(item("Set Up Desktop 2FA…", |t: &mut Self| t.send(TrayCommand::Open(token()))));
            }
            VaultStatus::Locked => {
                items.push(item("Unlock…", |t: &mut Self| t.send(TrayCommand::Unlock(token()))));
            }
            VaultStatus::Unlocked if !self.engine.has_vault_passphrase() => {
                items.push(item("Set a Vault Passphrase…", |t: &mut Self| t.send(TrayCommand::Open(token()))));
            }
            VaultStatus::Unlocked if now > self.live_until.load(Ordering::SeqCst) => {}
            VaultStatus::Unlocked => {
                let codes = self.engine.list_codes(now, None).unwrap_or_default();
                if codes.is_empty() {
                    items.push(
                        StandardItem { label: "No accounts yet".into(), enabled: false, ..Default::default() }.into(),
                    );
                }
                for c in codes.iter().take(MAX_ACCOUNTS) {
                    let id = c.account.id.clone();
                    items
                        .push(item(entry_label(c), move |t: &mut Self| t.send(TrayCommand::Copy(id.clone(), token()))));
                }
                if codes.len() > MAX_ACCOUNTS {
                    let more = format!("{} More…", codes.len() - MAX_ACCOUNTS);
                    items.push(item(more, |t: &mut Self| t.send(TrayCommand::Open(token()))));
                }
            }
        }
        if !items.is_empty() {
            items.push(MenuItem::Separator);
        }
        items.push(item("Open Desktop 2FA", |t: &mut Self| t.send(TrayCommand::Open(token()))));
        items.push(
            StandardItem {
                label: "Lock".into(),
                enabled: status == VaultStatus::Unlocked,
                activate: Box::new(|t: &mut Self| t.send(TrayCommand::Lock(token()))),
                ..Default::default()
            }
            .into(),
        );
        items.push(item("Quit", |t: &mut Self| t.send(TrayCommand::Quit(token()))));
        items
    }
}

pub struct TrayHandle {
    handle: Option<ksni::blocking::Handle<Indicator>>,
    available: Arc<AtomicBool>,
    live_until: Arc<AtomicU64>,
}

impl TrayHandle {
    pub fn spawn(icon: String, engine: Arc<VaultEngine>, tx: async_channel::Sender<TrayCommand>) -> Self {
        let available = Arc::new(AtomicBool::new(false));
        let live_until = Arc::new(AtomicU64::new(0));
        let ind = Indicator { tx, icon, engine, live_until: live_until.clone(), available: available.clone() };
        // `spawn` succeeds only after the item registered with a watcher (ksni
        // calls `watcher_online` only when a watcher *re*appears), so mark it
        // available here; `watcher_offline` clears it if the host goes away.
        // The D-Bus name is derived from our PID, so several instances coexist.
        let handle = match ind.spawn() {
            Ok(h) => {
                available.store(true, Ordering::SeqCst);
                Some(h)
            }
            Err(e) => {
                eprintln!("desktop2fa: no tray indicator: {e}");
                None
            }
        };
        Self { handle, available, live_until }
    }

    pub fn available(&self) -> bool {
        self.handle.is_some() && self.available.load(Ordering::SeqCst)
    }

    /// Rebuild the menu (state changed: locked, unlocked, accounts edited).
    pub fn refresh(&self) {
        if let Some(h) = &self.handle {
            h.update(|_| ());
        }
    }

    /// Every second: refresh the codes while the menu may be open, and once
    /// more right after that window to take them out of the menu.
    pub fn tick(&self) {
        let until = self.live_until.load(Ordering::SeqCst);
        if until > 0 && now_unix() <= until + 1 {
            self.refresh();
        }
    }

    pub fn shutdown(&self) {
        if let Some(h) = &self.handle {
            let _ = h.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_ffi::{AccountSummary, HashAlgorithmDto};

    fn view(issuer: &str, label: &str, t: OtpTypeDto, next: Option<&str>) -> AccountCodeView {
        AccountCodeView {
            account: AccountSummary {
                id: "x".into(),
                issuer: issuer.into(),
                label: label.into(),
                otp_type: t,
                algorithm: HashAlgorithmDto::Sha1,
                digits: 6,
                period: 30,
                counter: 0,
                pinned: false,
                sort_order: 0,
                tags: vec![],
            },
            code: "123456".into(),
            remaining_secs: 12,
            next_code: next.map(Into::into),
        }
    }

    #[test]
    fn labels() {
        let v = view("GitHub", "me_you@example.com", OtpTypeDto::Totp, Some("654321"));
        assert_eq!(entry_label(&v), "123 456   GitHub · me__you@example.com   (12 s)");
        let v = view("Bank", "", OtpTypeDto::Hotp, None);
        assert_eq!(entry_label(&v), "123 456   Bank");
    }
}
