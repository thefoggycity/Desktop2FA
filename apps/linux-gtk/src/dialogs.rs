//! Account dialogs: add, edit, delete, pin/move, show secret (with QR code),
//! the password prompts, and the selective file import.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Instant;

use adw::prelude::*;
use gtk::glib;
use vault_ffi::{
    AccountPatch, HashAlgorithmDto, ImportCandidate, ManualAccountInput, OtpTypeDto, SecurityError, UnlockMode,
    VaultError,
};
use zeroize::Zeroizing;

use crate::app::{imported_message, now_unix, App};
use crate::pages::secret_text;
use crate::text;

/// Ask for one or more secrets in an alert. `None` = cancelled (or the vault
/// locked meanwhile). Entries are cleared when the dialog closes.
pub async fn ask_secrets(
    app: &Rc<App>,
    heading: &str,
    body: &str,
    fields: &[&str],
    ok: &str,
) -> Option<Vec<Zeroizing<String>>> {
    let d = adw::AlertDialog::new(Some(heading), Some(body));
    d.add_responses(&[("cancel", "Cancel"), ("ok", ok)]);
    d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    d.set_default_response(Some("ok"));
    d.set_close_response("cancel");
    let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
    list.add_css_class("boxed-list");
    let rows: Vec<adw::PasswordEntryRow> = fields
        .iter()
        .map(|f| {
            let r = adw::PasswordEntryRow::builder().title(*f).activates_default(true).build();
            list.append(&r);
            r
        })
        .collect();
    d.set_extra_child(Some(&list));
    if let Some(r) = rows.first() {
        d.set_focus(Some(r));
    }
    app.track_dialog(&d);
    let generation = app.lock_generation();
    let resp = d.choose_future(Some(app.window())).await;
    let values: Vec<_> = rows.iter().map(secret_text).collect();
    for r in &rows {
        r.set_text("");
    }
    (resp == "ok" && app.lock_generation() == generation).then_some(values)
}

async fn confirm(app: &Rc<App>, heading: &str, body: &str, ok: &str, destructive: bool) -> bool {
    let d = adw::AlertDialog::new(Some(heading), Some(body));
    d.add_responses(&[("cancel", "Cancel"), ("ok", ok)]);
    d.set_response_appearance(
        "ok",
        if destructive { adw::ResponseAppearance::Destructive } else { adw::ResponseAppearance::Suggested },
    );
    d.set_default_response(Some("cancel"));
    d.set_close_response("cancel");
    app.track_dialog(&d);
    let generation = app.lock_generation();
    d.choose_future(Some(app.window())).await == "ok" && app.lock_generation() == generation
}

fn account(app: &App, id: &str) -> Option<vault_ffi::AccountSummary> {
    app.state.borrow().codes.iter().find(|c| c.account.id == id).map(|c| c.account.clone())
}

// ----- add manually ----------------------------------------------------------------

const TYPES: &[(&str, OtpTypeDto)] =
    &[("TOTP (time-based)", OtpTypeDto::Totp), ("HOTP (counter)", OtpTypeDto::Hotp), ("Steam", OtpTypeDto::Steam)];
const ALGORITHMS: &[(&str, HashAlgorithmDto)] = &[
    ("SHA-1", HashAlgorithmDto::Sha1),
    ("SHA-256", HashAlgorithmDto::Sha256),
    ("SHA-512", HashAlgorithmDto::Sha512),
    ("SHA-224", HashAlgorithmDto::Sha224),
    ("SHA-384", HashAlgorithmDto::Sha384),
];

fn string_list(items: &[&str]) -> gtk::StringList {
    gtk::StringList::new(items)
}

pub fn add_manual(app: &Rc<App>) {
    if !app.is_ready() {
        return;
    }
    let issuer = adw::EntryRow::builder().title("Service (e.g. GitHub)").build();
    let label = adw::EntryRow::builder().title("Account (e.g. you@example.com)").build();
    let secret = adw::PasswordEntryRow::builder().title("Setup key").activates_default(true).build();
    let main = adw::PreferencesGroup::builder()
        .description("Enter the setup key the site shows next to its QR code (letters A–Z and digits 2–7).")
        .build();
    main.add(&issuer);
    main.add(&label);
    main.add(&secret);

    let kind = adw::ComboRow::builder()
        .title("Type")
        .model(&string_list(&TYPES.iter().map(|t| t.0).collect::<Vec<_>>()))
        .build();
    let algo = adw::ComboRow::builder()
        .title("Algorithm")
        .model(&string_list(&ALGORITHMS.iter().map(|t| t.0).collect::<Vec<_>>()))
        .build();
    let digits = adw::SpinRow::with_range(4.0, 10.0, 1.0);
    digits.set_title("Digits");
    digits.set_value(6.0);
    let period = adw::SpinRow::with_range(1.0, 600.0, 1.0);
    period.set_title("Period (seconds)");
    period.set_value(30.0);
    let counter = adw::SpinRow::with_range(0.0, 1e15, 1.0);
    counter.set_title("Counter");
    counter.set_visible(false);
    let adv = adw::ExpanderRow::builder().title("Advanced").subtitle("TOTP · SHA-1 · 6 digits · 30 s").build();
    for r in [
        kind.upcast_ref::<gtk::Widget>(),
        algo.upcast_ref(),
        digits.upcast_ref(),
        period.upcast_ref(),
        counter.upcast_ref(),
    ] {
        adv.add_row(r);
    }
    let adv_group = adw::PreferencesGroup::new();
    adv_group.add(&adv);
    let update_kind = {
        let (kind, algo, digits, period, counter, adv) =
            (kind.clone(), algo.clone(), digits.clone(), period.clone(), counter.clone(), adv.clone());
        move || {
            let t = TYPES[kind.selected() as usize].1;
            counter.set_visible(t == OtpTypeDto::Hotp);
            period.set_visible(t != OtpTypeDto::Hotp);
            digits.set_sensitive(t != OtpTypeDto::Steam);
            algo.set_sensitive(t != OtpTypeDto::Steam);
            let s = match t {
                OtpTypeDto::Steam => "Steam · 5 characters".to_string(),
                OtpTypeDto::Hotp => {
                    format!("HOTP · {} · {} digits", ALGORITHMS[algo.selected() as usize].0, digits.value() as u32)
                }
                OtpTypeDto::Totp => format!(
                    "TOTP · {} · {} digits · {} s",
                    ALGORITHMS[algo.selected() as usize].0,
                    digits.value() as u32,
                    period.value() as u32
                ),
            };
            adv.set_subtitle(&s);
        }
    };
    let u = update_kind.clone();
    kind.connect_selected_notify(move |_| u());
    let u = update_kind.clone();
    algo.connect_selected_notify(move |_| u());
    let u = update_kind.clone();
    digits.connect_value_notify(move |_| u());
    period.connect_value_notify(move |_| update_kind());

    let error = gtk::Label::builder().wrap(true).visible(false).xalign(0.0).build();
    error.add_css_class("error");
    let err_group = adw::PreferencesGroup::new();
    err_group.add(&error);

    let page = adw::PreferencesPage::new();
    page.add(&main);
    page.add(&adv_group);
    page.add(&err_group);

    let header = adw::HeaderBar::builder().show_end_title_buttons(false).show_start_title_buttons(false).build();
    let cancel = gtk::Button::with_label("Cancel");
    let add = gtk::Button::with_label("Add");
    add.add_css_class("suggested-action");
    header.pack_start(&cancel);
    header.pack_end(&add);
    let tv = adw::ToolbarView::new();
    tv.add_top_bar(&header);
    tv.set_content(Some(&page));
    let d = adw::Dialog::builder().title("Add Account").content_width(420).content_height(560).child(&tv).build();
    d.set_default_widget(Some(&add));
    d.set_focus(Some(&issuer));
    app.track_dialog(&d);

    let dd = d.clone();
    cancel.connect_clicked(move |_| {
        dd.close();
    });
    let weak = Rc::downgrade(app);
    let dd = d.clone();
    add.connect_clicked(move |_| {
        let Some(app) = weak.upgrade() else { return };
        let input = ManualAccountInput {
            issuer: issuer.text().trim().to_string(),
            label: label.text().trim().to_string(),
            base32_secret: secret_text(&secret).to_string(),
            otp_type: TYPES[kind.selected() as usize].1,
            algorithm: ALGORITHMS[algo.selected() as usize].1,
            digits: digits.value() as u8,
            period: period.value() as u32,
            counter: counter.value() as u64,
            tags: vec![],
        };
        if input.base32_secret.trim().is_empty() {
            error.set_text("Enter the setup key.");
            error.set_visible(true);
            return;
        }
        match app.engine.add_manual(input) {
            Ok(a) => {
                secret.set_text("");
                dd.close();
                app.toast(&format!("Added {}", text::account_title(&a)));
                app.refresh_codes();
            }
            Err(e) => {
                error.set_text(&text::vault_error(&e).unwrap_or_default());
                error.set_visible(true);
            }
        }
    });
    d.present(Some(app.window()));
}

// ----- edit / delete / pin / move ---------------------------------------------------

pub fn edit_account(app: &Rc<App>, id: &str) {
    let Some(a) = account(app, id) else { return };
    let app = app.clone();
    let id = id.to_string();
    glib::spawn_future_local(async move {
        let d = adw::AlertDialog::new(Some("Edit Account"), None);
        d.add_responses(&[("cancel", "Cancel"), ("ok", "Save")]);
        d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
        d.set_default_response(Some("ok"));
        d.set_close_response("cancel");
        let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
        list.add_css_class("boxed-list");
        let issuer = adw::EntryRow::builder().title("Service").text(&a.issuer).activates_default(true).build();
        let label = adw::EntryRow::builder().title("Account").text(&a.label).activates_default(true).build();
        list.append(&issuer);
        list.append(&label);
        d.set_extra_child(Some(&list));
        app.track_dialog(&d);
        let generation = app.lock_generation();
        if d.choose_future(Some(app.window())).await != "ok" || app.lock_generation() != generation {
            return;
        }
        let patch = AccountPatch {
            issuer: Some(issuer.text().trim().to_string()),
            label: Some(label.text().trim().to_string()),
            ..Default::default()
        };
        if patch.issuer.as_deref() == Some("") && patch.label.as_deref() == Some("") {
            return app.toast("Enter a service or account name.");
        }
        match app.engine.update_account(id, patch) {
            Ok(_) => app.refresh_codes(),
            Err(e) => app.report(&e),
        }
    });
}

pub fn delete_account(app: &Rc<App>, id: &str) {
    let Some(a) = account(app, id) else { return };
    let app = app.clone();
    let id = id.to_string();
    glib::spawn_future_local(async move {
        let title = text::account_title(&a);
        let body = "You can't undo this. Turn off two-factor authentication for this account first, \
                    or make sure you have another way to sign in.";
        if !confirm(&app, &format!("Delete {title}?"), body, "Delete", true).await {
            return;
        }
        match app.engine.delete_account(id) {
            Ok(()) => {
                app.toast(&format!("Deleted {title}"));
                app.refresh_codes();
            }
            Err(e) => app.report(&e),
        }
    });
}

pub fn toggle_pin(app: &Rc<App>, id: &str) {
    let Some(a) = account(app, id) else { return };
    let patch = AccountPatch { pinned: Some(!a.pinned), ..Default::default() };
    match app.engine.update_account(id.to_string(), patch) {
        Ok(_) => app.refresh_codes(),
        Err(e) => app.report(&e),
    }
}

/// Move an account one place up (-1) or down (+1) in the full list.
pub fn move_account(app: &Rc<App>, id: &str, delta: isize) {
    let all = match app.engine.list_codes(now_unix(), None) {
        Ok(c) => c,
        Err(e) => return app.report(&e),
    };
    let mut ids: Vec<String> = all.iter().map(|c| c.account.id.clone()).collect();
    let Some(i) = ids.iter().position(|x| x == id) else { return };
    let j = i as isize + delta;
    if j < 0 || j as usize >= ids.len() {
        return;
    }
    ids.swap(i, j as usize);
    match app.engine.reorder_accounts(ids) {
        Ok(()) => app.refresh_codes(),
        Err(e) => app.report(&e),
    }
}

// ----- show secret ------------------------------------------------------------------

pub fn export_account(app: &Rc<App>, id: &str) {
    let Some(a) = account(app, id) else { return };
    let app = app.clone();
    let id = id.to_string();
    glib::spawn_future_local(async move {
        let title = text::account_title(&a);
        let generation = app.lock_generation();
        let uri = match export_uri(&app, &id, &title).await {
            Some(u) if app.lock_generation() == generation => u,
            _ => return,
        };
        show_secret(&app, &title, uri);
    });
}

async fn export_with_passphrase(app: &Rc<App>, id: &str, title: &str) -> Option<Result<String, VaultError>> {
    let v = ask_secrets(
        app,
        &format!("Show secret for {title}"),
        "Enter your vault passphrase.",
        &["Vault passphrase"],
        "Show",
    )
    .await?;
    let (id, p) = (id.to_string(), v[0].to_string());
    Some(app.run("Checking passphrase…", move |e| e.export_account_uri_with_passphrase(id, p)).await)
}

/// Re-authenticate according to the unlock mode and fetch the otpauth URI.
async fn export_uri(app: &Rc<App>, id: &str, title: &str) -> Option<Zeroizing<String>> {
    let mode = app.unlock_mode()?;
    let r = match mode {
        UnlockMode::PassphraseOnly => export_with_passphrase(app, id, title).await?,
        UnlockMode::KeystoreAppPassword => {
            if let Err(m) = app.state.borrow().throttle.check(Instant::now()) {
                app.toast(&m);
                return None;
            }
            let v = ask_secrets(
                app,
                &format!("Show secret for {title}"),
                "Enter your app password.",
                &["App password"],
                "Show",
            )
            .await?;
            let (id2, p) = (id.to_string(), v[0].to_string());
            let r = app.run("Checking app password…", move |e| e.export_account_uri_with_app_password(id2, p)).await;
            match &r {
                Err(VaultError::WrongAppPassword) => app.state.borrow_mut().throttle.record_failure(Instant::now()),
                Ok(_) => app.state.borrow_mut().throttle.reset(),
                _ => {}
            }
            r
        }
        UnlockMode::Keystore | UnlockMode::KeystoreNoPrompt => {
            let id2 = id.to_string();
            let r = app
                .run("Waiting for authentication…", move |e| {
                    e.export_account_uri(id2, "show a two-factor secret".into())
                })
                .await;
            match r {
                // polkit missing or broken: the vault passphrase always works.
                Err(VaultError::Security { source: SecurityError::Unavailable { .. } }) => {
                    export_with_passphrase(app, id, title).await?
                }
                r => r,
            }
        }
    };
    match r {
        Ok(u) => Some(Zeroizing::new(u)),
        Err(e) => {
            app.report(&e);
            None
        }
    }
}

fn qr_drawing(data: &str) -> Option<gtk::DrawingArea> {
    let code = qrcode::QrCode::new(data.as_bytes()).ok()?;
    let w = code.width();
    let dark: Vec<bool> = code.to_colors().into_iter().map(|c| c == qrcode::Color::Dark).collect();
    let area = gtk::DrawingArea::builder().content_width(240).content_height(240).halign(gtk::Align::Center).build();
    area.set_draw_func(move |_, cr, width, height| {
        let quiet = 4.0;
        let n = w as f64 + 2.0 * quiet;
        let size = f64::from(width.min(height));
        let m = (size / n).floor().max(1.0);
        let off_x = ((f64::from(width) - m * n) / 2.0).floor();
        let off_y = ((f64::from(height) - m * n) / 2.0).floor();
        cr.set_source_rgb(1.0, 1.0, 1.0);
        cr.rectangle(off_x, off_y, m * n, m * n);
        let _ = cr.fill();
        cr.set_source_rgb(0.0, 0.0, 0.0);
        for y in 0..w {
            for x in 0..w {
                if dark[y * w + x] {
                    cr.rectangle(off_x + (x as f64 + quiet) * m, off_y + (y as f64 + quiet) * m, m, m);
                }
            }
        }
        let _ = cr.fill();
    });
    Some(area)
}

fn show_secret(app: &Rc<App>, title: &str, uri: Zeroizing<String>) {
    let bx = gtk::Box::new(gtk::Orientation::Vertical, 12);
    bx.set_margin_top(12);
    bx.set_margin_bottom(18);
    bx.set_margin_start(18);
    bx.set_margin_end(18);
    let warn = gtk::Label::builder()
        .label("Anyone who sees this QR code or link can generate your codes. Scan it with another authenticator, then close this window.")
        .wrap(true)
        .justify(gtk::Justification::Center)
        .build();
    warn.add_css_class("dim-label");
    bx.append(&warn);
    if let Some(qr) = qr_drawing(&uri) {
        qr.add_css_class("card");
        bx.append(&qr);
    }
    let link = gtk::Label::builder()
        .label(uri.as_str())
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::Char)
        .selectable(true)
        .xalign(0.0)
        .build();
    link.add_css_class("monospace");
    link.add_css_class("caption");
    let exp = gtk::Expander::builder().label("Show link").child(&link).build();
    bx.append(&exp);
    let copy = gtk::Button::builder().label("Copy Link").halign(gtk::Align::Center).build();
    copy.add_css_class("pill");
    bx.append(&copy);

    let header = adw::HeaderBar::new();
    let tv = adw::ToolbarView::new();
    tv.add_top_bar(&header);
    tv.set_content(Some(&bx));
    let d = adw::Dialog::builder().title(format!("Secret for {title}")).content_width(380).child(&tv).build();
    app.track_dialog(&d);
    let weak = Rc::downgrade(app);
    let uri = Rc::new(RefCell::new(Some(uri)));
    let u = uri.clone();
    copy.connect_clicked(move |_| {
        let Some(app) = weak.upgrade() else { return };
        let clear = app.state.borrow().settings.as_ref().map(|s| s.clipboard_clear_secs).unwrap_or(30);
        if let Some(uri) = u.borrow().as_ref() {
            match crate::security::clipboard::copy_concealed(uri, clear) {
                Ok(()) => app.toast("Link copied"),
                Err(e) => app.toast(&format!("Could not copy: {e}")),
            }
        }
    });
    d.connect_closed(move |_| {
        uri.borrow_mut().take(); // zeroized on drop
        link.set_label("");
    });
    d.present(Some(app.window()));
}

// ----- file import ----------------------------------------------------------------------

/// Parse an import file (2FAS backup, otpauth link list), asking for the
/// backup password if needed, then let the user pick what to import.
pub fn stage_import(app: &Rc<App>, content: Zeroizing<String>, name: String) {
    let app = app.clone();
    glib::spawn_future_local(async move {
        let generation = app.lock_generation();
        let mut password: Option<Zeroizing<String>> = None;
        let candidates = loop {
            let (c, p) = (content.to_string(), password.as_ref().map(|p| p.to_string()));
            match app.run("Reading import file…", move |e| e.stage_import(c, p)).await {
                Ok(c) => break c,
                Err(e @ (VaultError::ImportPasswordRequired | VaultError::ImportWrongPassword)) => {
                    let body = if matches!(e, VaultError::ImportWrongPassword) {
                        "Wrong password. Try again."
                    } else {
                        "Enter the password you chose when you exported it."
                    };
                    match ask_secrets(&app, "This backup is password protected", body, &["Backup password"], "Open")
                        .await
                    {
                        Some(mut v) => password = Some(v.remove(0)),
                        None => return,
                    }
                }
                Err(e) => return app.report(&e),
            }
        };
        if app.lock_generation() != generation {
            return;
        }
        if candidates.iter().all(|c| c.duplicate) {
            app.engine.cancel_import();
            return app.toast(if candidates.is_empty() {
                "No accounts found in this file."
            } else {
                "Everything in this file is already in your vault."
            });
        }
        pick_import(&app, &name, candidates);
    });
}

fn candidate_subtitle(c: &ImportCandidate) -> String {
    if c.duplicate {
        return "Already in your vault".into();
    }
    let alg = ALGORITHMS.iter().find(|a| a.1 == c.algorithm).map(|a| a.0).unwrap_or("?");
    match c.otp_type {
        OtpTypeDto::Totp => format!("TOTP · {alg} · {} digits · {} s", c.digits, c.period),
        OtpTypeDto::Hotp => format!("HOTP · {alg} · {} digits", c.digits),
        OtpTypeDto::Steam => "Steam".into(),
    }
}

fn pick_import(app: &Rc<App>, name: &str, candidates: Vec<ImportCandidate>) {
    let group = adw::PreferencesGroup::builder()
        .title(format!("{} accounts found", candidates.len()))
        .description(format!("From {name}"))
        .build();
    let all = gtk::Button::builder().label("Select None").valign(gtk::Align::Center).build();
    all.add_css_class("flat");
    group.set_header_suffix(Some(&all));
    let mut checks = Vec::new();
    for c in &candidates {
        let check =
            gtk::CheckButton::builder().active(!c.duplicate).sensitive(!c.duplicate).valign(gtk::Align::Center).build();
        let title = if c.issuer.is_empty() { c.label.clone() } else { c.issuer.clone() };
        let sub = if c.issuer.is_empty() || c.label.is_empty() {
            candidate_subtitle(c)
        } else {
            format!("{} — {}", c.label, candidate_subtitle(c))
        };
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&title))
            .subtitle(glib::markup_escape_text(&sub))
            .activatable_widget(&check)
            .sensitive(!c.duplicate)
            .build();
        row.add_prefix(&check);
        group.add(&row);
        checks.push((c.index, check));
    }
    let checks = Rc::new(checks);
    let c2 = checks.clone();
    all.connect_clicked(move |b| {
        let select = b.label().as_deref() == Some("Select All");
        for (_, c) in c2.iter().filter(|(_, c)| c.is_sensitive()) {
            c.set_active(select);
        }
        b.set_label(if select { "Select None" } else { "Select All" });
    });

    let page = adw::PreferencesPage::new();
    page.add(&group);
    let header = adw::HeaderBar::builder().show_end_title_buttons(false).show_start_title_buttons(false).build();
    let cancel = gtk::Button::with_label("Cancel");
    let import = gtk::Button::with_label("Import");
    import.add_css_class("suggested-action");
    header.pack_start(&cancel);
    header.pack_end(&import);
    let tv = adw::ToolbarView::new();
    tv.add_top_bar(&header);
    tv.set_content(Some(&page));
    let d = adw::Dialog::builder().title("Import Accounts").content_width(440).content_height(560).child(&tv).build();
    app.track_dialog(&d);

    let committed = Rc::new(std::cell::Cell::new(false));
    let dd = d.clone();
    cancel.connect_clicked(move |_| {
        dd.close();
    });
    let weak = Rc::downgrade(app);
    let (dd, cm) = (d.clone(), committed.clone());
    import.connect_clicked(move |_| {
        let Some(app) = weak.upgrade() else { return };
        let indices: Vec<u32> = checks.iter().filter(|(_, c)| c.is_active()).map(|(i, _)| *i).collect();
        if indices.is_empty() {
            return;
        }
        cm.set(true);
        match app.engine.commit_import(indices) {
            Ok(n) => app.toast(&imported_message(n as usize)),
            Err(e) => app.report(&e),
        }
        dd.close();
        app.refresh_codes();
    });
    let weak = Rc::downgrade(app);
    d.connect_closed(move |_| {
        if !committed.get() {
            if let Some(app) = weak.upgrade() {
                app.engine.cancel_import();
            }
        }
    });
    d.present(Some(app.window()));
}
