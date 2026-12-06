//! Application state and wiring: one `App` per process, owning the engine,
//! the window and its pages. Engine calls that can prompt (polkit, keyring) or
//! are slow (Argon2id) run on a worker thread; all UI state lives on the main
//! thread. While locked no codes or other secret-derived data are kept here.

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use adw::prelude::*;
use gtk::{gdk, gio, glib};
use vault_ffi::{
    AccountCodeView, BiometricKind, KeystoreIsolation, SecurityError, UnlockMode, VaultEngine, VaultError,
    VaultSettingsDto, VaultStatus,
};
use zeroize::Zeroizing;

use crate::config::{AppConfig, Preferences};
use crate::pages::{CodesPage, LockPage, SetPassphrasePage, SetupPage};
use crate::security::{clipboard, LinuxSecurity, Shared};
use crate::text::{self, AttemptThrottle};
use crate::tray::{TrayCommand, TrayHandle};

/// Run `f` on a fresh thread and await its result on the main loop.
/// (Not the GIO pool: a polkit dialog can block for minutes.)
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = async_channel::bounded(1);
    std::thread::spawn(move || {
        let _ = tx.send_blocking(f());
    });
    rx.recv().await.expect("worker thread panicked")
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Default)]
pub struct State {
    pub status: Option<VaultStatus>,
    pub unlock_mode: Option<UnlockMode>,
    pub has_vault_passphrase: bool,
    pub settings: Option<VaultSettingsDto>,
    pub codes: Vec<AccountCodeView>,
    pub busy: u32,
    pub busy_label: Option<String>,
    pub throttle: AttemptThrottle,
    /// The last keyring read failed because the key is missing.
    pub keyring_key_missing: bool,
    /// No-prompt mode: an automatic unlock is running.
    pub auto_unlocking: bool,
    /// No-prompt mode: why the last automatic unlock failed.
    pub auto_unlock_error: Option<String>,
    /// After a failed automatic unlock, don't retry until a manual unlock.
    pub auto_unlock_suppressed: bool,
    pub lock_generation: u64,
    pub startup_error: Option<String>,
    pub last_activity_note: Option<Instant>,
    pub query: String,
}

pub struct Ui {
    pub window: adw::ApplicationWindow,
    pub toasts: adw::ToastOverlay,
    pub stack: gtk::Stack,
    pub content: gtk::Widget,
    pub add_button: gtk::MenuButton,
    pub search_button: gtk::ToggleButton,
    pub lock_button: gtk::Button,
    pub spinner: adw::Spinner,
    pub search_bar: gtk::SearchBar,
    pub search_entry: gtk::SearchEntry,
    pub error_page: adw::StatusPage,
    pub setup: SetupPage,
    pub lock: LockPage,
    pub set_pass: SetPassphrasePage,
    pub codes: CodesPage,
}

pub struct App {
    pub cfg: AppConfig,
    pub gtk_app: adw::Application,
    pub engine: Arc<VaultEngine>,
    pub state: RefCell<State>,
    pub prefs: RefCell<Preferences>,
    ui: OnceCell<Ui>,
    tray: RefCell<Option<TrayHandle>>,
    session_watch: RefCell<Option<crate::session::SessionWatch>>,
    /// Open dialogs; all are closed when the vault locks.
    dialogs: RefCell<Vec<glib::WeakRef<adw::Dialog>>>,
    last_page: RefCell<String>,
    shown_once: Cell<bool>,
}

impl App {
    pub fn new(cfg: AppConfig, gtk_app: adw::Application) -> Rc<Self> {
        let security = Arc::new(LinuxSecurity::new(cfg.keystore_service.clone()));
        let engine = VaultEngine::new(cfg.vault_path().to_string_lossy().into_owned(), Box::new(Shared(security)))
            .expect("non-empty vault path");
        let mut state = State::default();
        if let Err(e) = cfg.prepare_vault_dir() {
            state.startup_error =
                Some(format!("Could not create the vault folder at {}: {e}", cfg.vault_dir.display()));
        }
        let prefs = Preferences::load(&cfg);
        Rc::new(Self {
            cfg,
            gtk_app,
            engine,
            state: RefCell::new(state),
            prefs: RefCell::new(prefs),
            ui: OnceCell::new(),
            tray: RefCell::new(None),
            session_watch: RefCell::new(None),
            dialogs: RefCell::new(Vec::new()),
            last_page: RefCell::new(String::new()),
            shown_once: Cell::new(false),
        })
    }

    pub fn ui(&self) -> &Ui {
        self.ui.get().expect("UI built")
    }

    pub fn window(&self) -> &adw::ApplicationWindow {
        &self.ui().window
    }

    // ----- derived state ------------------------------------------------------

    pub fn status(&self) -> VaultStatus {
        self.state.borrow().status.unwrap_or(VaultStatus::Uninitialized)
    }

    pub fn unlock_mode(&self) -> Option<UnlockMode> {
        self.state.borrow().unlock_mode
    }

    /// Unlocked and complete: codes and account actions are available.
    pub fn is_ready(&self) -> bool {
        let s = self.state.borrow();
        s.status == Some(VaultStatus::Unlocked) && s.has_vault_passphrase
    }

    pub fn system_auth(&self) -> BiometricKind {
        self.engine.system_authentication()
    }

    pub fn shows_keystore_warning(&self) -> bool {
        self.engine.keystore_isolation() == KeystoreIsolation::UserSession
    }

    pub fn is_busy(&self) -> bool {
        self.state.borrow().busy > 0
    }

    // ----- startup ------------------------------------------------------------

    /// Build the window (once) and start ticking, tray and session hooks.
    pub fn startup(self: &Rc<Self>) {
        if self.ui.get().is_some() {
            return;
        }
        let ui = crate::window::build(self);
        let _ = self.ui.set(ui);
        crate::window::install_actions(self);
        self.refresh_status();
        self.start_ticking();

        let (tx, rx) = async_channel::unbounded();
        let icon = crate::window::tray_icon_name();
        *self.tray.borrow_mut() = Some(TrayHandle::spawn(icon, self.engine.clone(), tx));
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            while let Ok(cmd) = rx.recv().await {
                let Some(app) = weak.upgrade() else { break };
                match cmd {
                    TrayCommand::Copy(id, token) => {
                        if crate::security::clipboard::can_copy_now() {
                            app.copy_code_quietly(&id);
                            crate::xwayland::end_launch_feedback(token.as_deref());
                        } else {
                            app.show_window_with_token(token);
                        }
                    }
                    TrayCommand::Unlock(token) | TrayCommand::Open(token) => app.show_window_with_token(token),
                    TrayCommand::Lock(token) => {
                        app.lock();
                        crate::xwayland::end_launch_feedback(token.as_deref());
                    }
                    TrayCommand::Quit(token) => {
                        crate::xwayland::end_launch_feedback(token.as_deref());
                        app.quit();
                    }
                }
            }
        });

        let weak = Rc::downgrade(self);
        *self.session_watch.borrow_mut() = Some(crate::session::watch(move |why| {
            if let Some(app) = weak.upgrade() {
                app.system_will_sleep_or_lock(why);
            }
        }));

        #[cfg(debug_assertions)]
        if let Some(dir) = self.cfg.debug_snapshot_dir.clone() {
            crate::debug::start(self, dir);
        } else {
            crate::debug::unlock_from_env(self);
        }
    }

    pub fn show_window(self: &Rc<Self>) {
        self.show_window_with_token(None);
    }

    /// `token`: XDG activation token (from the tray host), so the window may
    /// take focus on Wayland.
    pub fn show_window_with_token(self: &Rc<Self>, token: Option<String>) {
        if let Some(t) = token.as_deref().filter(|t| !t.is_empty()) {
            self.window().set_startup_id(t);
        }
        self.window().present();
        self.shown_once.set(true);
        self.request_auto_unlock();
    }

    pub fn first_activation(self: &Rc<Self>) {
        if self.cfg.start_hidden && !self.shown_once.get() && self.tray_available_soon() {
            self.shown_once.set(true);
            return; // autostart: stay in the top bar
        }
        self.show_window();
    }

    fn tray_available_soon(&self) -> bool {
        // The tray registers asynchronously; trust that it will if it spawned.
        self.tray.borrow().as_ref().is_some()
    }

    pub fn tray_available(&self) -> bool {
        self.tray.borrow().as_ref().is_some_and(|t| t.available())
    }

    pub fn quit(&self) {
        self.engine.lock();
        clipboard::clear_now();
        if let Some(t) = self.tray.borrow().as_ref() {
            t.shutdown();
        }
        self.gtk_app.quit();
    }

    // ----- ticking / status ---------------------------------------------------

    fn start_ticking(self: &Rc<Self>) {
        let weak = Rc::downgrade(self);
        // 1 Hz, re-aligned to wall-clock seconds each time so codes flip on time.
        fn schedule(weak: std::rc::Weak<App>) {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
            let wait = Duration::from_millis(1020) - Duration::from_millis(u64::from(now.subsec_millis()));
            glib::timeout_add_local_once(wait, move || {
                if let Some(app) = weak.upgrade() {
                    app.tick();
                    schedule(weak);
                }
            });
        }
        schedule(weak);
    }

    pub fn tick(self: &Rc<Self>) {
        if let Some(t) = self.tray.borrow().as_ref() {
            t.tick();
        }
        match self.status() {
            VaultStatus::Unlocked => {
                if self.engine.lock_if_idle(now_unix()) {
                    self.did_lock();
                } else {
                    self.refresh_codes();
                }
            }
            s => {
                if self.engine.status() != s {
                    self.refresh_status();
                } else if !self.state.borrow().throttle.remaining(Instant::now()).is_zero() {
                    self.ui().lock.sync(self); // throttle countdown text
                }
            }
        }
    }

    pub fn refresh_status(self: &Rc<Self>) {
        let status = self.engine.status();
        {
            let mut s = self.state.borrow_mut();
            s.status = Some(status);
            s.unlock_mode = self.engine.unlock_mode();
            s.has_vault_passphrase = self.engine.has_vault_passphrase();
            if status == VaultStatus::Unlocked {
                s.settings = self.engine.get_settings().ok();
            } else {
                s.settings = None;
                s.codes.clear();
            }
        }
        if let Some(t) = self.tray.borrow().as_ref() {
            t.refresh();
        }
        self.refresh_codes();
        self.sync_ui();
    }

    pub fn refresh_codes(self: &Rc<Self>) {
        if !self.is_ready() {
            self.state.borrow_mut().codes.clear();
            return;
        }
        let query = self.state.borrow().query.clone();
        let q = (!query.trim().is_empty()).then_some(query);
        match self.engine.list_codes(now_unix(), q) {
            Ok(codes) => self.state.borrow_mut().codes = codes,
            Err(VaultError::Locked) => return self.did_lock(),
            Err(_) => self.state.borrow_mut().codes.clear(),
        }
        if let Some(ui) = self.ui.get() {
            ui.codes.update(self);
        }
    }

    /// Show the page for the current state and update the header.
    pub fn sync_ui(self: &Rc<Self>) {
        let Some(ui) = self.ui.get() else { return };
        let (page, ready) = {
            let s = self.state.borrow();
            let page = if s.startup_error.is_some() {
                "error"
            } else {
                match s.status.unwrap_or(VaultStatus::Uninitialized) {
                    VaultStatus::Uninitialized => "setup",
                    VaultStatus::Locked => "locked",
                    VaultStatus::Unlocked if !s.has_vault_passphrase => "set-passphrase",
                    VaultStatus::Unlocked => "codes",
                }
            };
            (page, page == "codes")
        };
        if let Some(e) = &self.state.borrow().startup_error {
            ui.error_page.set_description(Some(&glib::markup_escape_text(e)));
        }
        ui.add_button.set_visible(ready);
        ui.search_button.set_visible(ready);
        ui.lock_button.set_visible(self.status() == VaultStatus::Unlocked);
        if !ready {
            ui.search_bar.set_search_mode(false);
        }
        self.set_action_enabled("win.lock", self.status() == VaultStatus::Unlocked);
        for name in ["win.add-manual", "win.import-file", "win.scan-screen", "win.paste", "win.search"] {
            self.set_action_enabled(name, ready);
        }
        match page {
            "setup" => ui.setup.sync(self),
            "locked" => ui.lock.sync(self),
            "set-passphrase" => ui.set_pass.sync(self),
            "codes" => ui.codes.update(self),
            _ => {}
        }
        if ui.stack.visible_child_name().as_deref() != Some(page) {
            ui.stack.set_visible_child_name(page);
        }
        let changed = *self.last_page.borrow() != page;
        if changed {
            *self.last_page.borrow_mut() = page.to_string();
            match page {
                "setup" => ui.setup.focus(),
                "locked" => ui.lock.focus(self),
                _ => {}
            }
        }
    }

    fn set_action_enabled(&self, name: &str, enabled: bool) {
        let (group, action) = name.split_once('.').unwrap();
        let map: Option<gio::ActionMap> = match group {
            "win" => Some(self.window().clone().upcast()),
            _ => Some(self.gtk_app.clone().upcast()),
        };
        if let Some(a) = map.and_then(|m| m.lookup_action(action)).and_downcast::<gio::SimpleAction>() {
            a.set_enabled(enabled);
        }
    }

    // ----- busy / feedback ----------------------------------------------------

    fn set_busy(self: &Rc<Self>, label: Option<&str>) {
        {
            let mut s = self.state.borrow_mut();
            match label {
                Some(l) => {
                    s.busy += 1;
                    s.busy_label = Some(l.to_string());
                }
                None => {
                    s.busy = s.busy.saturating_sub(1);
                    if s.busy == 0 {
                        s.busy_label = None;
                    }
                }
            }
        }
        if let Some(ui) = self.ui.get() {
            let busy = self.is_busy();
            ui.spinner.set_visible(busy);
            ui.content.set_sensitive(!busy);
            ui.spinner.set_tooltip_text(self.state.borrow().busy_label.as_deref());
            if ui.stack.visible_child_name().as_deref() == Some("locked") {
                ui.lock.sync(self);
            }
        }
    }

    /// Run an engine call on a worker thread, with the busy indicator.
    pub async fn run<T: Send + 'static>(
        self: &Rc<Self>,
        label: &str,
        f: impl FnOnce(&VaultEngine) -> T + Send + 'static,
    ) -> T {
        self.set_busy(Some(label));
        let engine = self.engine.clone();
        let r = blocking(move || f(&engine)).await;
        self.set_busy(None);
        r
    }

    pub fn toast(&self, msg: &str) {
        if let Some(ui) = self.ui.get() {
            let t = adw::Toast::new(&glib::markup_escape_text(msg));
            t.set_timeout(3);
            ui.toasts.add_toast(t);
        }
    }

    /// Toast an engine error (silent for cancellations); locks the UI if the vault locked.
    pub fn report(self: &Rc<Self>, e: &VaultError) {
        if matches!(e, VaultError::Locked) && self.status() == VaultStatus::Unlocked {
            self.refresh_status();
        }
        if let Some(m) = text::vault_error(e) {
            self.toast(&m);
        }
    }

    pub fn track_dialog(&self, d: &impl IsA<adw::Dialog>) {
        let mut v = self.dialogs.borrow_mut();
        v.retain(|w| w.upgrade().is_some());
        v.push(d.upcast_ref::<adw::Dialog>().downgrade());
    }

    // ----- locking --------------------------------------------------------------

    pub fn lock(self: &Rc<Self>) {
        self.engine.lock();
        self.did_lock();
    }

    pub fn did_lock(self: &Rc<Self>) {
        {
            let mut s = self.state.borrow_mut();
            s.lock_generation += 1;
            s.codes.clear();
            s.settings = None;
            s.query.clear();
        }
        self.engine.cancel_import();
        let dialogs: Vec<_> = self.dialogs.borrow_mut().drain(..).filter_map(|w| w.upgrade()).collect();
        for d in dialogs {
            d.force_close();
        }
        if let Some(ui) = self.ui.get() {
            ui.search_entry.set_text("");
            ui.codes.clear();
        }
        self.refresh_status();
    }

    pub fn lock_generation(&self) -> u64 {
        self.state.borrow().lock_generation
    }

    pub fn system_will_sleep_or_lock(self: &Rc<Self>, why: &str) {
        if self.status() != VaultStatus::Unlocked {
            return;
        }
        let lock_on_sleep = self.state.borrow().settings.as_ref().is_none_or(|s| s.lock_on_sleep);
        if lock_on_sleep {
            eprintln!("desktop2fa: locking ({why})");
            self.lock();
        }
    }

    /// Postpone auto-lock on user interaction (throttled to every 2 s).
    pub fn note_activity(&self) {
        if self.status() != VaultStatus::Unlocked {
            return;
        }
        let now = Instant::now();
        let mut s = self.state.borrow_mut();
        if s.last_activity_note.is_some_and(|t| now.duration_since(t) < Duration::from_secs(2)) {
            return;
        }
        s.last_activity_note = Some(now);
        drop(s);
        self.engine.note_activity(now_unix());
    }

    // ----- setup / unlock ---------------------------------------------------------

    pub async fn setup(
        self: &Rc<Self>,
        vault_passphrase: Zeroizing<String>,
        mode: UnlockMode,
        app_password: Option<Zeroizing<String>>,
    ) -> Result<(), String> {
        if mode == UnlockMode::Keystore && !text::system_auth_available(self.system_auth()) {
            return Err("System authentication is not available on this computer.".into());
        }
        self.cfg.prepare_vault_dir().map_err(|e| format!("Could not create the vault folder: {e}"))?;
        let ap = app_password.map(|p| p.to_string());
        let pass = vault_passphrase.to_string();
        let r = self.run("Creating vault…", move |e| e.initialize(mode, pass, ap, false)).await;
        self.state.borrow_mut().throttle.reset();
        self.refresh_status();
        r.map_err(|e| text::vault_error(&e).unwrap_or_default())
    }

    fn after_unlock(self: &Rc<Self>) {
        {
            let mut s = self.state.borrow_mut();
            s.throttle.reset();
            s.keyring_key_missing = false;
            s.auto_unlock_suppressed = false;
            s.auto_unlock_error = None;
        }
        self.engine.note_activity(now_unix());
        self.refresh_status();
    }

    fn note_unlock_error(self: &Rc<Self>, e: &VaultError) {
        if matches!(e, VaultError::Security { source: SecurityError::NotFound }) {
            self.state.borrow_mut().keyring_key_missing = true;
        }
        self.refresh_status();
    }

    /// Polkit (Keystore mode) or nothing (no-prompt mode); the engine decides.
    pub async fn unlock_with_system(self: &Rc<Self>) -> Result<(), VaultError> {
        if self.is_busy() {
            return Ok(());
        }
        self.state.borrow_mut().auto_unlock_error = None;
        let label = if self.unlock_mode() == Some(UnlockMode::KeystoreNoPrompt) {
            "Unlocking…"
        } else {
            "Waiting for authentication…"
        };
        match self.run(label, |e| e.unlock("unlock your two-factor codes".into())).await {
            Ok(()) => {
                self.after_unlock();
                Ok(())
            }
            Err(e) => {
                self.note_unlock_error(&e);
                Err(e)
            }
        }
    }

    pub async fn unlock_with_app_password(self: &Rc<Self>, password: Zeroizing<String>) -> Result<(), String> {
        if password.is_empty() {
            return Err("Enter your app password.".into());
        }
        self.state.borrow().throttle.check(Instant::now())?;
        let pw = password.to_string();
        match self.run("Checking app password…", move |e| e.unlock_with_app_password(pw)).await {
            Ok(()) => {
                self.after_unlock();
                Ok(())
            }
            Err(e) => {
                if matches!(e, VaultError::WrongAppPassword) {
                    self.state.borrow_mut().throttle.record_failure(Instant::now());
                }
                self.note_unlock_error(&e);
                Err(text::vault_error(&e).unwrap_or_default())
            }
        }
    }

    pub async fn unlock_with_passphrase(self: &Rc<Self>, pass: Zeroizing<String>, rebind: bool) -> Result<(), String> {
        if pass.is_empty() {
            return Err("Enter your vault passphrase.".into());
        }
        let p = pass.to_string();
        match self.run("Checking passphrase…", move |e| e.unlock_with_vault_passphrase(p, rebind)).await {
            Ok(()) => {
                self.after_unlock();
                Ok(())
            }
            Err(e) => {
                self.refresh_status();
                Err(text::vault_error(&e).unwrap_or_default())
            }
        }
    }

    /// No-prompt mode: unlock without interaction when the window is shown.
    /// Never retries by itself after a failure.
    pub fn request_auto_unlock(self: &Rc<Self>) {
        {
            let s = self.state.borrow();
            if s.status != Some(VaultStatus::Locked)
                || s.unlock_mode != Some(UnlockMode::KeystoreNoPrompt)
                || s.startup_error.is_some()
                || s.busy > 0
                || s.auto_unlocking
                || s.auto_unlock_suppressed
            {
                return;
            }
        }
        self.state.borrow_mut().auto_unlocking = true;
        self.sync_ui();
        let app = self.clone();
        glib::spawn_future_local(async move {
            let r = app.run("Unlocking…", |e| e.unlock("unlock your two-factor codes".into())).await;
            app.state.borrow_mut().auto_unlocking = false;
            match r {
                Ok(()) => app.after_unlock(),
                Err(VaultError::Locked) => app.refresh_status(), // lock() won the race
                Err(e) => {
                    {
                        let mut s = app.state.borrow_mut();
                        s.auto_unlock_suppressed = true;
                        s.auto_unlock_error = Some(
                            text::vault_error(&e)
                                .unwrap_or_else(|| "Unlocking was cancelled. Click Unlock to try again.".into()),
                        );
                    }
                    app.note_unlock_error(&e);
                }
            }
        });
    }

    pub async fn set_vault_passphrase(self: &Rc<Self>, pass: Zeroizing<String>) -> Result<(), String> {
        let p = pass.to_string();
        let r =
            self.run("Saving passphrase…", move |e| e.set_vault_passphrase(p, "set a vault passphrase".into())).await;
        self.refresh_status();
        r.map_err(|e| text::vault_error(&e).unwrap_or_default())
    }

    // ----- codes ----------------------------------------------------------------

    /// From the top-bar menu: no toast (the window is usually hidden, and a
    /// queued toast would pop up later); errors still show the window.
    pub fn copy_code_quietly(self: &Rc<Self>, id: &str) {
        self.note_activity();
        match self.engine.copy_code(id.to_string(), now_unix()) {
            Ok(()) => self.refresh_codes(), // HOTP counter moved
            Err(e) => {
                self.show_window();
                self.report(&e);
            }
        }
    }

    pub fn copy_code(self: &Rc<Self>, id: &str) {
        self.note_activity();
        let title = self
            .state
            .borrow()
            .codes
            .iter()
            .find(|c| c.account.id == id)
            .map(|c| text::account_title(&c.account))
            .unwrap_or_default();
        match self.engine.copy_code(id.to_string(), now_unix()) {
            Ok(()) => {
                self.toast(&format!("Copied code for {title}"));
                self.refresh_codes(); // HOTP counter moved
            }
            Err(e) => self.report(&e),
        }
    }

    pub fn set_query(self: &Rc<Self>, q: &str) {
        self.state.borrow_mut().query = q.to_string();
        self.refresh_codes();
    }

    /// Import whatever `text` is: one or more otpauth / migration links, or a
    /// 2FAS backup / link list (staged with a selection dialog).
    pub fn import_text(self: &Rc<Self>, content: Zeroizing<String>, name: &str) {
        let t = content.trim();
        if (t.starts_with("otpauth://") || t.starts_with("otpauth-migration://")) && !t.contains('\n') {
            {
                match self.engine.import_uri(t.to_string()) {
                    Ok(added) => {
                        self.toast(&imported_message(added.len()));
                        self.refresh_codes();
                    }
                    Err(e) => self.report(&e),
                }
                return;
            }
        }
        crate::dialogs::stage_import(self, content, name.to_string());
    }

    pub fn import_texture(self: &Rc<Self>, texture: &gdk::Texture) {
        let (w, h, rgba) = crate::portal::texture_rgba(texture);
        match self.engine.import_qr_rgba(w, h, rgba) {
            Ok(added) => {
                self.toast(&imported_message(added.len()));
                self.refresh_codes();
            }
            Err(e) => self.report(&e),
        }
    }

    /// Load a dropped / chosen file: images are scanned for QR codes, anything
    /// else is treated as an import file.
    pub fn import_file(self: &Rc<Self>, file: gio::File) {
        let app = self.clone();
        glib::spawn_future_local(async move {
            let name = file.basename().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            let bytes = match file.load_contents_future().await {
                Ok((b, _)) => Zeroizing::new(b.to_vec()),
                Err(e) => return app.toast(&format!("Could not read {name}: {}", e.message())),
            };
            if bytes.len() > 16 * 1024 * 1024 {
                return app.toast("That file is too large to import.");
            }
            if let Ok(tex) = gdk::Texture::from_bytes(&glib::Bytes::from(&bytes[..])) {
                return app.import_texture(&tex);
            }
            match std::str::from_utf8(&bytes) {
                Ok(s) => app.import_text(Zeroizing::new(s.to_string()), &name),
                Err(_) => app.toast("This file is neither an image nor a text or 2FAS backup."),
            }
        });
    }

    pub fn paste_import(self: &Rc<Self>) {
        let Some(display) = gdk::Display::default() else { return };
        let cb = display.clipboard();
        let app = self.clone();
        glib::spawn_future_local(async move {
            if cb.formats().contains_type(gdk::Texture::static_type()) {
                match cb.read_texture_future().await {
                    Ok(Some(t)) => return app.import_texture(&t),
                    _ => return app.toast("Could not read the image on the clipboard."),
                }
            }
            match cb.read_text_future().await {
                Ok(Some(t)) if !t.trim().is_empty() => app.import_text(Zeroizing::new(t.to_string()), "clipboard"),
                _ => app.toast("The clipboard has no otpauth link or QR code image."),
            }
        });
    }

    pub fn scan_screen(self: &Rc<Self>) {
        let app = self.clone();
        glib::spawn_future_local(async move {
            let generation = app.lock_generation();
            match crate::portal::capture_screen().await {
                Ok(Some(t)) if app.lock_generation() == generation && app.is_ready() => app.import_texture(&t),
                Ok(_) => {}
                Err(e) => app.toast(&format!("Screen capture failed: {e}")),
            }
        });
    }
}

pub fn imported_message(n: usize) -> String {
    match n {
        0 => "Nothing new to import.".into(),
        1 => "Added 1 account.".into(),
        n => format!("Added {n} accounts."),
    }
}
