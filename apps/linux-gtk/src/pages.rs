//! The window's pages: first-run setup, lock screen, "set a vault
//! passphrase" (old vaults) and the code list. Plus the unlock-choice
//! controls shared with Settings.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};
use vault_ffi::{OtpTypeDto, UnlockMode};
use zeroize::Zeroizing;

use crate::app::App;
use crate::text::{self, OpenGate, UnlockChoice};

pub fn secret_text(e: &impl IsA<gtk::Editable>) -> Zeroizing<String> {
    Zeroizing::new(e.text().to_string())
}

fn clear(e: &impl IsA<gtk::Editable>) {
    e.set_text("");
}

fn error_label() -> gtk::Label {
    let l = gtk::Label::builder().wrap(true).justify(gtk::Justification::Center).visible(false).build();
    l.add_css_class("error");
    l
}

pub fn set_error(l: &gtk::Label, msg: Option<&str>) {
    l.set_text(msg.unwrap_or(""));
    l.set_visible(msg.is_some_and(|m| !m.is_empty()));
}

/// The "?" button with the "How unlocking works" popover.
pub fn help_button() -> gtk::MenuButton {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 8);
    b.set_margin_top(12);
    b.set_margin_bottom(12);
    b.set_margin_start(12);
    b.set_margin_end(12);
    b.set_width_request(320);
    let t = gtk::Label::builder().label(text::HELP_TITLE).xalign(0.0).build();
    t.add_css_class("title-4");
    b.append(&t);
    for (head, body) in text::help_paragraphs() {
        let h = gtk::Label::builder().label(head).xalign(0.0).build();
        h.add_css_class("heading");
        let p = gtk::Label::builder().label(body).xalign(0.0).wrap(true).max_width_chars(44).build();
        b.append(&h);
        b.append(&p);
    }
    let pop = gtk::Popover::builder().child(&b).build();
    let button = gtk::MenuButton::builder()
        .icon_name("help-about-symbolic")
        .tooltip_text(text::HELP_TITLE)
        .popover(&pop)
        .valign(gtk::Align::Center)
        .build();
    button.add_css_class("flat");
    button
}

// ----- unlock choice controls (setup + settings) ------------------------------------

pub struct ChoiceControls {
    pub keyring_group: adw::PreferencesGroup,
    pub gate_group: adw::PreferencesGroup,
    pub keyring: adw::SwitchRow,
    gates: Vec<(OpenGate, adw::ActionRow, gtk::CheckButton)>,
    on_change: RefCell<Option<Box<dyn Fn()>>>,
}

impl ChoiceControls {
    pub fn new(app: &Rc<App>, with_help: bool) -> Rc<Self> {
        let kind = app.system_auth();
        let keyring_group = adw::PreferencesGroup::builder().title("Unlocking").build();
        if with_help {
            keyring_group.set_header_suffix(Some(&help_button()));
        }
        let keyring = adw::SwitchRow::builder().title(text::KEYRING_SWITCH).subtitle(text::keyring_help()).build();
        keyring_group.add(&keyring);
        let warning = adw::ActionRow::builder().subtitle(text::USER_SESSION_KEYSTORE_WARNING).build();
        let icon = gtk::Image::from_icon_name("dialog-warning-symbolic");
        icon.add_css_class("warning");
        warning.add_prefix(&icon);
        warning.set_visible(app.shows_keystore_warning());
        keyring_group.add(&warning);

        let gate_group = adw::PreferencesGroup::builder().title(text::GATE_GROUP_TITLE).build();
        let mut gates = Vec::new();
        let mut first: Option<gtk::CheckButton> = None;
        for gate in [OpenGate::System, OpenGate::AppPassword, OpenGate::None] {
            let check = gtk::CheckButton::new();
            check.set_valign(gtk::Align::Center);
            if let Some(f) = &first {
                check.set_group(Some(f));
            } else {
                first = Some(check.clone());
            }
            let row = adw::ActionRow::builder()
                .title(text::gate_title(gate, kind))
                .subtitle(text::gate_caption(gate, kind))
                .activatable_widget(&check)
                .build();
            row.add_prefix(&check);
            if gate == OpenGate::System && !text::system_auth_available(kind) {
                row.set_sensitive(false);
            }
            gate_group.add(&row);
            gates.push((gate, row, check));
        }
        let this = Rc::new(Self { keyring_group, gate_group, keyring, gates, on_change: RefCell::new(None) });
        let weak = Rc::downgrade(&this);
        this.keyring.connect_active_notify(move |_| {
            if let Some(t) = weak.upgrade() {
                t.changed();
            }
        });
        for (_, _, check) in &this.gates {
            let weak = Rc::downgrade(&this);
            check.connect_toggled(move |c| {
                if c.is_active() {
                    if let Some(t) = weak.upgrade() {
                        t.changed();
                    }
                }
            });
        }
        this
    }

    pub fn connect_changed(&self, f: impl Fn() + 'static) {
        *self.on_change.borrow_mut() = Some(Box::new(f));
    }

    fn changed(&self) {
        self.sync_sensitivity();
        if let Some(f) = self.on_change.borrow().as_ref() {
            f();
        }
    }

    fn sync_sensitivity(&self) {
        self.gate_group.set_sensitive(self.keyring.is_active());
    }

    pub fn choice(&self) -> UnlockChoice {
        let gate = self.gates.iter().find(|(_, _, c)| c.is_active()).map(|(g, _, _)| *g).unwrap_or(OpenGate::System);
        UnlockChoice { use_keyring: self.keyring.is_active(), gate }
    }

    pub fn set_choice(&self, c: UnlockChoice) {
        self.keyring.set_active(c.use_keyring);
        for (g, _, check) in &self.gates {
            if *g == c.gate {
                check.set_active(true);
            }
        }
        self.sync_sensitivity();
    }
}

// ----- setup ---------------------------------------------------------------------------

pub struct SetupPage {
    pub root: gtk::ScrolledWindow,
    pass1: adw::PasswordEntryRow,
    pass2: adw::PasswordEntryRow,
    choice: Rc<ChoiceControls>,
    app_group: adw::PreferencesGroup,
    app1: adw::PasswordEntryRow,
    app2: adw::PasswordEntryRow,
    error: gtk::Label,
    initialized: Cell<bool>,
}

impl SetupPage {
    pub fn new(app: &Rc<App>) -> Self {
        // (Not an AdwStatusPage: it scrolls by itself inside another scroller.)
        let intro = gtk::Box::new(gtk::Orientation::Vertical, 6);
        let icon = gtk::Image::builder().icon_name(crate::config::APP_ID).pixel_size(96).margin_bottom(6).build();
        let title = gtk::Label::new(Some("Welcome to Desktop 2FA"));
        title.add_css_class("title-1");
        let desc = gtk::Label::builder()
            .label("Your two-factor codes are kept in an encrypted vault on this computer.")
            .wrap(true)
            .justify(gtk::Justification::Center)
            .build();
        intro.append(&icon);
        intro.append(&title);
        intro.append(&desc);

        let pass_group = adw::PreferencesGroup::builder()
            .title("Vault passphrase")
            .description(format!(
                "{} At least {} characters.",
                text::vault_passphrase_help(),
                vault_ffi::vault_passphrase_min_len()
            ))
            .build();
        let pass1 = adw::PasswordEntryRow::builder().title("Vault passphrase").build();
        let pass2 = adw::PasswordEntryRow::builder().title("Repeat passphrase").build();
        pass_group.add(&pass1);
        pass_group.add(&pass2);

        let choice = ChoiceControls::new(app, true);
        let app_group = adw::PreferencesGroup::builder()
            .title("App password")
            .description(format!("At least {} characters.", vault_ffi::app_password_min_len()))
            .build();
        let app1 = adw::PasswordEntryRow::builder().title("App password").build();
        let app2 = adw::PasswordEntryRow::builder().title("Repeat app password").build();
        app_group.add(&app1);
        app_group.add(&app2);

        let error = error_label();
        let create = gtk::Button::builder().label("Create Vault").halign(gtk::Align::Center).build();
        create.add_css_class("pill");
        create.add_css_class("suggested-action");

        let bx = gtk::Box::new(gtk::Orientation::Vertical, 24);
        bx.set_margin_top(12);
        bx.set_margin_bottom(24);
        bx.set_margin_start(12);
        bx.set_margin_end(12);
        bx.append(&intro);
        bx.append(&pass_group);
        bx.append(&choice.keyring_group);
        bx.append(&choice.gate_group);
        bx.append(&app_group);
        bx.append(&error);
        bx.append(&create);
        let clamp = adw::Clamp::builder().maximum_size(520).child(&bx).build();
        let root = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).child(&clamp).build();

        let ag = app_group.clone();
        let ch = Rc::downgrade(&choice);
        choice.connect_changed(move || {
            if let Some(c) = ch.upgrade() {
                ag.set_visible(c.choice().mode() == UnlockMode::KeystoreAppPassword);
            }
        });
        let page = Self { root, pass1, pass2, choice, app_group, app1, app2, error, initialized: Cell::new(false) };

        let weak = Rc::downgrade(app);
        let (p1, p2, a1, a2, err, ch) = (
            page.pass1.clone(),
            page.pass2.clone(),
            page.app1.clone(),
            page.app2.clone(),
            page.error.clone(),
            page.choice.clone(),
        );
        create.connect_clicked(move |_| {
            let Some(app) = weak.upgrade() else { return };
            let pass = secret_text(&p1);
            if pass.as_str() != secret_text(&p2).as_str() {
                return set_error(&err, Some("The passphrases don't match."));
            }
            let mode = ch.choice().mode();
            let app_pw = if mode == UnlockMode::KeystoreAppPassword {
                let a = secret_text(&a1);
                if a.is_empty() {
                    return set_error(&err, Some("Enter an app password."));
                }
                if a.as_str() != secret_text(&a2).as_str() {
                    return set_error(&err, Some("The app passwords don't match."));
                }
                Some(a)
            } else {
                None
            };
            set_error(&err, None);
            let (p1, p2, a1, a2, err) = (p1.clone(), p2.clone(), a1.clone(), a2.clone(), err.clone());
            glib::spawn_future_local(async move {
                match app.setup(pass, mode, app_pw).await {
                    Ok(()) => {
                        for e in [&p1, &p2, &a1, &a2] {
                            clear(e);
                        }
                    }
                    Err(m) => set_error(&err, Some(&m)),
                }
            });
        });
        page
    }

    pub fn sync(&self, app: &Rc<App>) {
        if !self.initialized.replace(true) {
            self.choice.set_choice(UnlockChoice::default_for(app.system_auth()));
        }
        self.app_group.set_visible(self.choice.choice().mode() == UnlockMode::KeystoreAppPassword);
    }

    pub fn focus(&self) {
        self.pass1.grab_focus();
    }
}

// ----- lock screen ---------------------------------------------------------------------

pub struct LockPage {
    pub root: adw::StatusPage,
    entry: gtk::PasswordEntry,
    rebind: gtk::CheckButton,
    unlock: gtk::Button,
    spinner: adw::Spinner,
    alt: gtk::Button,
    error: gtk::Label,
    /// The user chose "Use vault passphrase instead".
    use_passphrase: Rc<Cell<bool>>,
}

impl LockPage {
    pub fn new(app: &Rc<App>) -> Self {
        let entry = gtk::PasswordEntry::builder().show_peek_icon(true).build();
        let rebind = gtk::CheckButton::with_label("Save the key in my keyring again");
        let unlock = gtk::Button::builder().label("Unlock").halign(gtk::Align::Center).build();
        unlock.add_css_class("pill");
        unlock.add_css_class("suggested-action");
        let spinner = adw::Spinner::builder().height_request(32).build();
        let alt = gtk::Button::builder().label("Use vault passphrase instead").halign(gtk::Align::Center).build();
        alt.add_css_class("link");
        let error = error_label();
        let bx = gtk::Box::new(gtk::Orientation::Vertical, 12);
        for w in [
            entry.upcast_ref::<gtk::Widget>(),
            rebind.upcast_ref(),
            unlock.upcast_ref(),
            spinner.upcast_ref(),
            error.upcast_ref(),
            alt.upcast_ref(),
        ] {
            bx.append(w);
        }
        let clamp = adw::Clamp::builder().maximum_size(340).child(&bx).build();
        let root =
            adw::StatusPage::builder().icon_name("system-lock-screen-symbolic").title("Locked").child(&clamp).build();
        let page = Self { root, entry, rebind, unlock, spinner, alt, error, use_passphrase: Rc::new(Cell::new(false)) };

        let go = {
            let weak = Rc::downgrade(app);
            let (entry, rebind, err, use_pp) =
                (page.entry.clone(), page.rebind.clone(), page.error.clone(), page.use_passphrase.clone());
            move || {
                let Some(app) = weak.upgrade() else { return };
                if app.is_busy() {
                    return;
                }
                let mode = app.unlock_mode();
                let secret = secret_text(&entry);
                clear(&entry);
                set_error(&err, None);
                let (err, use_pp, rebind) = (err.clone(), use_pp.clone(), rebind.clone());
                glib::spawn_future_local(async move {
                    let r = if use_pp.get() || mode == Some(UnlockMode::PassphraseOnly) {
                        let rb = rebind.is_visible() && rebind.is_active();
                        app.unlock_with_passphrase(secret, rb).await
                    } else if mode == Some(UnlockMode::KeystoreAppPassword) {
                        app.unlock_with_app_password(secret).await
                    } else {
                        app.unlock_with_system().await.map_err(|e| text::vault_error(&e).unwrap_or_default())
                    };
                    match r {
                        Ok(()) => use_pp.set(false),
                        Err(m) => {
                            set_error(&err, (!m.is_empty()).then_some(m.as_str()));
                            if app.state.borrow().keyring_key_missing {
                                use_pp.set(true);
                            }
                            app.ui().lock.sync(&app);
                            app.ui().lock.focus(&app);
                        }
                    }
                });
            }
        };
        let g = go.clone();
        page.unlock.connect_clicked(move |_| g());
        page.entry.connect_activate(move |_| go());

        let weak = Rc::downgrade(app);
        let (use_pp, err) = (page.use_passphrase.clone(), page.error.clone());
        page.alt.connect_clicked(move |_| {
            let Some(app) = weak.upgrade() else { return };
            use_pp.set(!use_pp.get());
            set_error(&err, None);
            app.ui().lock.sync(&app);
            app.ui().lock.focus(&app);
        });
        page
    }

    pub fn sync(&self, app: &Rc<App>) {
        let (mode, busy, auto, auto_err, missing, wait, busy_label) = {
            let s = app.state.borrow();
            (
                s.unlock_mode,
                s.busy > 0,
                s.auto_unlocking,
                s.auto_unlock_error.clone(),
                s.keyring_key_missing,
                s.throttle.check(std::time::Instant::now()).err(),
                s.busy_label.clone(),
            )
        };
        let kind = app.system_auth();
        let passphrase_only = mode == Some(UnlockMode::PassphraseOnly);
        let use_pp = self.use_passphrase.get() || passphrase_only;
        let (desc, placeholder): (String, Option<&str>) = if use_pp {
            let d = if passphrase_only {
                "Enter your vault passphrase to see your codes."
            } else {
                "Your vault passphrase opens the vault in every mode."
            };
            (d.into(), Some("Vault passphrase"))
        } else {
            match mode {
                Some(UnlockMode::KeystoreAppPassword) => ("Enter your app password.".into(), Some("App password")),
                Some(UnlockMode::KeystoreNoPrompt) => ("Opens without asking.".into(), None),
                _ => (format!("Unlock with your {}.", text::system_auth_name(kind).to_lowercase()), None),
            }
        };
        self.root.set_description(Some(&glib::markup_escape_text(&desc)));
        self.entry.set_visible(placeholder.is_some());
        if let Some(p) = placeholder {
            self.entry.set_placeholder_text(Some(p));
        }
        let keystore_mode = !passphrase_only && mode.is_some();
        self.rebind.set_visible(use_pp && keystore_mode);
        if missing {
            self.rebind.set_active(true);
        }
        self.alt.set_visible(keystore_mode);
        self.alt.set_label(if self.use_passphrase.get() { "Back" } else { "Use vault passphrase instead" });
        let show_spinner = busy || auto;
        self.spinner.set_visible(show_spinner);
        self.spinner.set_tooltip_text(busy_label.as_deref());
        self.unlock.set_visible(!show_spinner);
        let throttled = !use_pp && mode == Some(UnlockMode::KeystoreAppPassword) && wait.is_some();
        self.unlock.set_sensitive(!throttled);
        if throttled {
            set_error(&self.error, wait.as_deref());
        } else if let Some(e) = auto_err.filter(|_| mode == Some(UnlockMode::KeystoreNoPrompt) && !use_pp) {
            set_error(&self.error, Some(&e));
        }
    }

    pub fn focus(&self, _app: &Rc<App>) {
        if self.entry.is_visible() {
            self.entry.grab_focus();
        } else {
            self.unlock.grab_focus();
        }
    }
}

// ----- set passphrase (vaults from before it was mandatory) ----------------------------

pub struct SetPassphrasePage {
    pub root: adw::StatusPage,
}

impl SetPassphrasePage {
    pub fn new(app: &Rc<App>) -> Self {
        let p1 = gtk::PasswordEntry::builder().placeholder_text("New vault passphrase").show_peek_icon(true).build();
        let p2 = gtk::PasswordEntry::builder().placeholder_text("Repeat passphrase").show_peek_icon(true).build();
        let set = gtk::Button::builder().label("Set Passphrase").halign(gtk::Align::Center).build();
        set.add_css_class("pill");
        set.add_css_class("suggested-action");
        let lock = gtk::Button::builder().label("Lock").halign(gtk::Align::Center).action_name("win.lock").build();
        lock.add_css_class("pill");
        let error = error_label();
        let bx = gtk::Box::new(gtk::Orientation::Vertical, 12);
        bx.append(&p1);
        bx.append(&p2);
        bx.append(&error);
        bx.append(&set);
        bx.append(&lock);
        let root = adw::StatusPage::builder()
            .icon_name("dialog-password-symbolic")
            .title("Set a vault passphrase")
            .description(format!(
                "This vault was made before a vault passphrase was required. {} At least {} characters.",
                text::vault_passphrase_help(),
                vault_ffi::vault_passphrase_min_len()
            ))
            .child(&adw::Clamp::builder().maximum_size(340).child(&bx).build())
            .build();
        let weak = Rc::downgrade(app);
        set.connect_clicked(move |_| {
            let Some(app) = weak.upgrade() else { return };
            let a = secret_text(&p1);
            if a.as_str() != secret_text(&p2).as_str() {
                return set_error(&error, Some("The passphrases don't match."));
            }
            set_error(&error, None);
            let (p1, p2, error) = (p1.clone(), p2.clone(), error.clone());
            glib::spawn_future_local(async move {
                match app.set_vault_passphrase(a).await {
                    Ok(()) => {
                        clear(&p1);
                        clear(&p2);
                    }
                    Err(m) => set_error(&error, (!m.is_empty()).then_some(m.as_str())),
                }
            });
        });
        Self { root }
    }

    pub fn sync(&self, _app: &Rc<App>) {}
}

// ----- codes -----------------------------------------------------------------------------

struct CodeRow {
    id: String,
    code: gtk::Label,
    next: gtk::Label,
    ring: gtk::DrawingArea,
    frac: Rc<Cell<f64>>,
}

pub struct CodesPage {
    pub root: gtk::Stack,
    list: gtk::ListBox,
    rows: RefCell<Vec<CodeRow>>,
    /// What the rows were built from (rebuild only when this changes).
    signature: RefCell<Vec<String>>,
    empty: adw::StatusPage,
}

impl CodesPage {
    pub fn new(app: &Rc<App>) -> Self {
        let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).valign(gtk::Align::Start).build();
        list.add_css_class("boxed-list");
        let weak = Rc::downgrade(app);
        list.connect_row_activated(move |_, row| {
            if let Some(app) = weak.upgrade() {
                app.copy_code(&row.widget_name());
            }
        });
        let clamp = adw::Clamp::builder()
            .maximum_size(560)
            .child(&list)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        let scroller = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).child(&clamp).build();

        let buttons = gtk::Box::new(gtk::Orientation::Vertical, 12);
        buttons.set_halign(gtk::Align::Center);
        for (label, action) in [
            ("Enter Manually…", "win.add-manual"),
            ("Scan QR Code on Screen…", "win.scan-screen"),
            ("Import File or QR Image…", "win.import-file"),
        ] {
            let b = gtk::Button::builder().label(label).action_name(action).build();
            b.add_css_class("pill");
            buttons.append(&b);
        }
        let empty = adw::StatusPage::builder()
            .icon_name("dialog-password-symbolic")
            .title("No accounts yet")
            .description(
                "Add an account from its QR code or setup key. You can also drop a QR image or a 2FAS backup here.",
            )
            .child(&buttons)
            .build();
        let none = adw::StatusPage::builder().icon_name("system-search-symbolic").title("No matches").build();

        let root = gtk::Stack::new();
        root.add_named(&scroller, Some("list"));
        root.add_named(&empty, Some("empty"));
        root.add_named(&none, Some("none"));
        Self { root, list, rows: RefCell::new(Vec::new()), signature: RefCell::new(Vec::new()), empty }
    }

    pub fn clear(&self) {
        self.rows.borrow_mut().clear();
        self.signature.borrow_mut().clear();
        while let Some(c) = self.list.first_child() {
            self.list.remove(&c);
        }
    }

    pub fn update(&self, app: &Rc<App>) {
        let s = app.state.borrow();
        let codes = &s.codes;
        if codes.is_empty() {
            self.clear();
            self.root.set_visible_child_name(if s.query.trim().is_empty() { "empty" } else { "none" });
            let _ = &self.empty;
            return;
        }
        self.root.set_visible_child_name("list");
        let sig: Vec<String> = codes
            .iter()
            .map(|c| {
                let a = &c.account;
                format!("{}\u{1}{}\u{1}{}\u{1}{}\u{1}{:?}", a.id, a.issuer, a.label, a.pinned, a.otp_type)
            })
            .collect();
        if *self.signature.borrow() != sig {
            self.clear();
            let n = codes.len();
            for (i, c) in codes.iter().enumerate() {
                let (row, widget) = build_row(c, i == 0, i + 1 == n);
                self.list.append(&widget);
                self.rows.borrow_mut().push(row);
            }
            *self.signature.borrow_mut() = sig;
        }
        for (row, c) in self.rows.borrow().iter().zip(codes.iter()) {
            debug_assert_eq!(row.id, c.account.id);
            let grouped = text::grouped_code(&c.code);
            if row.code.text() != grouped {
                row.code.set_text(&grouped);
            }
            let totp = c.account.otp_type != OtpTypeDto::Hotp;
            row.ring.set_visible(totp);
            if totp {
                set_ring(&row.ring, &row.frac, c.remaining_secs, c.account.period);
            }
            match &c.next_code {
                Some(n) => {
                    row.next.set_text(&text::grouped_code(n));
                    row.next.set_visible(true);
                }
                None => row.next.set_visible(false),
            }
        }
    }
}

fn build_row(c: &vault_ffi::AccountCodeView, first: bool, last: bool) -> (CodeRow, gtk::ListBoxRow) {
    let a = &c.account;
    let title = gtk::Label::builder()
        .label(text::account_title(a))
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .build();
    title.add_css_class("heading");
    let texts = gtk::Box::new(gtk::Orientation::Vertical, 2);
    texts.set_hexpand(true);
    texts.set_valign(gtk::Align::Center);
    let title_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    if a.pinned {
        let pin = gtk::Image::from_icon_name("view-pin-symbolic");
        pin.set_tooltip_text(Some("Pinned"));
        pin.add_css_class("dim-label");
        title_box.append(&pin);
    }
    title_box.append(&title);
    texts.append(&title_box);
    if let Some(sub) = text::account_subtitle(a) {
        let l = gtk::Label::builder().label(sub).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).build();
        l.add_css_class("dim-label");
        l.add_css_class("caption");
        texts.append(&l);
    }

    let next = gtk::Label::builder().visible(false).valign(gtk::Align::Center).tooltip_text("Next code").build();
    next.add_css_class("dim-label");
    next.add_css_class("numeric");
    next.add_css_class("caption");
    let code = gtk::Label::builder().valign(gtk::Align::Center).selectable(false).build();
    code.add_css_class("title-3");
    code.add_css_class("monospace");
    code.add_css_class("numeric");
    if a.otp_type == OtpTypeDto::Hotp {
        code.set_tooltip_text(Some("Copying uses this code and moves to the next one"));
    }

    let (ring, frac) = countdown_ring();

    let menu = gio::Menu::new();
    let item = |label: &str, action: &str| {
        let i = gio::MenuItem::new(Some(label), None);
        i.set_action_and_target_value(Some(action), Some(&a.id.to_variant()));
        i
    };
    let s1 = gio::Menu::new();
    s1.append_item(&item("Copy Code", "win.copy"));
    s1.append_item(&item(if a.pinned { "Unpin" } else { "Pin to Top" }, "win.toggle-pin"));
    if !first {
        s1.append_item(&item("Move Up", "win.move-up"));
    }
    if !last {
        s1.append_item(&item("Move Down", "win.move-down"));
    }
    menu.append_section(None, &s1);
    let s2 = gio::Menu::new();
    s2.append_item(&item("Edit…", "win.edit"));
    s2.append_item(&item("Show Secret / QR Code…", "win.export"));
    s2.append_item(&item("Delete…", "win.delete"));
    menu.append_section(None, &s2);
    let more = gtk::MenuButton::builder()
        .icon_name("view-more-symbolic")
        .menu_model(&menu)
        .valign(gtk::Align::Center)
        .tooltip_text("More")
        .build();
    more.add_css_class("flat");

    let hb = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    hb.set_margin_top(10);
    hb.set_margin_bottom(10);
    hb.set_margin_start(12);
    hb.set_margin_end(6);
    hb.append(&texts);
    hb.append(&next);
    hb.append(&code);
    hb.append(&ring);
    hb.append(&more);
    let row = gtk::ListBoxRow::builder().child(&hb).activatable(true).name(a.id.as_str()).build();
    row.set_tooltip_text(Some("Click to copy"));
    (CodeRow { id: a.id.clone(), code, next, ring, frac }, row)
}

/// A small countdown ring; the cell holds the fraction left (1.0 = fresh).
fn countdown_ring() -> (gtk::DrawingArea, Rc<Cell<f64>>) {
    let frac = Rc::new(Cell::new(1.0));
    let ring = gtk::DrawingArea::builder().content_width(22).content_height(22).valign(gtk::Align::Center).build();
    let f = frac.clone();
    ring.set_draw_func(move |w, cr, width, height| {
        let col = w.color();
        let (cx, cy) = (f64::from(width) / 2.0, f64::from(height) / 2.0);
        let r = cx.min(cy) - 2.5;
        cr.set_line_width(3.0);
        cr.set_source_rgba(f64::from(col.red()), f64::from(col.green()), f64::from(col.blue()), 0.15);
        cr.arc(cx, cy, r, 0.0, std::f64::consts::TAU);
        let _ = cr.stroke();
        cr.set_source_rgba(f64::from(col.red()), f64::from(col.green()), f64::from(col.blue()), 0.85);
        let start = -std::f64::consts::FRAC_PI_2;
        cr.arc(cx, cy, r, start, start + std::f64::consts::TAU * f.get());
        let _ = cr.stroke();
    });
    (ring, frac)
}

/// Update a countdown ring (turns red in the last 5 s).
fn set_ring(ring: &gtk::DrawingArea, frac: &Cell<f64>, remaining: u32, period: u32) {
    frac.set(crate::window::fraction(remaining, period));
    if remaining <= 5 {
        ring.add_css_class("error");
    } else {
        ring.remove_css_class("error");
    }
    ring.set_tooltip_text(Some(&format!("{remaining} s left")));
    ring.queue_draw();
}
