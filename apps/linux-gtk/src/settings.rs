//! Settings: app preferences, vault settings, unlocking, passwords, backup, reset.
//! The engine enforces which changes need the vault passphrase; the dialog
//! only asks for what `unlock_change_requirements` says it will need.

use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};
use vault_ffi::{UnlockMode, VaultStatus};
use zeroize::Zeroizing;

use crate::app::App;
use crate::config;
use crate::dialogs::ask_secrets;
use crate::pages::ChoiceControls;
use crate::text::{self, OpenGate, UnlockChoice};

pub fn present(app: &Rc<App>) {
    let d = adw::PreferencesDialog::new();
    d.set_title("Settings");
    d.add(&general_page(app, &d));
    if app.is_ready() {
        d.add(&security_page(app, &d));
    }
    app.track_dialog(&d);
    d.present(Some(app.window()));
}

fn general_page(app: &Rc<App>, dialog: &adw::PreferencesDialog) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::builder().title("General").icon_name("preferences-system-symbolic").build();

    let g = adw::PreferencesGroup::builder().title("App").build();
    let quit = adw::SwitchRow::builder()
        .title("Quit when the window is closed")
        .subtitle("Otherwise Desktop 2FA keeps running in the top bar")
        .active(app.prefs.borrow().quit_on_close)
        .build();
    let weak = Rc::downgrade(app);
    let dlg = dialog.clone();
    quit.connect_active_notify(move |r| {
        let Some(app) = weak.upgrade() else { return };
        app.prefs.borrow_mut().quit_on_close = r.is_active();
        let saved = app.prefs.borrow().save(&app.cfg);
        if let Err(e) = saved {
            dlg.add_toast(adw::Toast::new(&format!("Could not save: {e}")));
        }
    });
    g.add(&quit);
    let login = adw::SwitchRow::builder()
        .title("Start at login")
        .subtitle("In the background, in the top bar")
        .active(config::autostart_enabled())
        .build();
    let dlg = dialog.clone();
    login.connect_active_notify(move |r| {
        if let Err(e) = config::set_autostart(r.is_active()) {
            dlg.add_toast(adw::Toast::new(&format!("Could not change autostart: {e}")));
        }
    });
    g.add(&login);
    page.add(&g);

    if let Some(settings) = app.state.borrow().settings.clone().filter(|_| app.is_ready()) {
        let v = adw::PreferencesGroup::builder().title("Vault").build();
        let auto = adw::ComboRow::builder()
            .title("Lock after inactivity")
            .model(&gtk::StringList::new(&text::AUTO_LOCK_CHOICES.iter().map(|c| c.0).collect::<Vec<_>>()))
            .selected(text::choice_index(text::AUTO_LOCK_CHOICES, settings.auto_lock_secs) as u32)
            .build();
        let clip = adw::ComboRow::builder()
            .title("Clear copied codes after")
            .model(&gtk::StringList::new(&text::CLIPBOARD_CHOICES.iter().map(|c| c.0).collect::<Vec<_>>()))
            .selected(text::choice_index(text::CLIPBOARD_CHOICES, settings.clipboard_clear_secs) as u32)
            .build();
        let sleep = adw::SwitchRow::builder()
            .title("Lock when the screen locks")
            .subtitle("Also on sleep and when switching users")
            .active(settings.lock_on_sleep)
            .build();
        let save = {
            let weak = Rc::downgrade(app);
            let (auto, clip, sleep, dlg) = (auto.clone(), clip.clone(), sleep.clone(), dialog.clone());
            move || {
                let Some(app) = weak.upgrade() else { return };
                let s = vault_ffi::VaultSettingsDto {
                    auto_lock_secs: text::AUTO_LOCK_CHOICES[auto.selected() as usize].1,
                    clipboard_clear_secs: text::CLIPBOARD_CHOICES[clip.selected() as usize].1,
                    lock_on_sleep: sleep.is_active(),
                };
                match app.engine.update_settings(s.clone()) {
                    Ok(()) => app.state.borrow_mut().settings = Some(s),
                    Err(e) => {
                        dlg.add_toast(adw::Toast::new(&text::vault_error(&e).unwrap_or_default()));
                    }
                }
            }
        };
        let s = save.clone();
        auto.connect_selected_notify(move |_| s());
        let s = save.clone();
        clip.connect_selected_notify(move |_| s());
        sleep.connect_active_notify(move |_| save());
        v.add(&auto);
        v.add(&clip);
        v.add(&sleep);
        page.add(&v);
    }

    let loc = adw::PreferencesGroup::builder().title("Location").build();
    let row = adw::ActionRow::builder()
        .title("Vault file")
        .subtitle(glib::markup_escape_text(&app.cfg.vault_path().to_string_lossy()))
        .subtitle_selectable(true)
        .build();
    loc.add(&row);
    page.add(&loc);
    page
}

fn security_page(app: &Rc<App>, dialog: &adw::PreferencesDialog) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::builder().title("Security").icon_name("security-high-symbolic").build();
    let current = app.unlock_mode().unwrap_or(UnlockMode::PassphraseOnly);
    let fallback =
        if text::system_auth_available(app.system_auth()) { OpenGate::System } else { OpenGate::AppPassword };

    // Unlocking
    let controls = ChoiceControls::new(app, true);
    controls.set_choice(UnlockChoice::from_mode(current, fallback));
    let apply = adw::ButtonRow::builder().title("Apply Changes…").sensitive(false).build();
    apply.add_css_class("suggested-action");
    controls.gate_group.add(&apply);
    let weak_c = Rc::downgrade(&controls);
    let ap = apply.clone();
    controls.connect_changed(move || {
        if let Some(c) = weak_c.upgrade() {
            ap.set_sensitive(c.choice().mode() != current);
        }
    });
    let weak = Rc::downgrade(app);
    let (c, dlg) = (controls.clone(), dialog.clone());
    apply.connect_activated(move |_| {
        let Some(app) = weak.upgrade() else { return };
        let target = c.choice().mode();
        let dlg = dlg.clone();
        glib::spawn_future_local(async move {
            match change_unlock_mode(&app, current, target).await {
                Some(Ok(())) => {
                    app.refresh_status();
                    dlg.close();
                    app.toast("Unlocking settings changed.");
                }
                Some(Err(m)) if !m.is_empty() => dlg.add_toast(adw::Toast::new(&m)),
                _ => {}
            }
        });
    });
    page.add(&controls.keyring_group);
    page.add(&controls.gate_group);

    // Passwords
    let pw = adw::PreferencesGroup::builder().title("Passwords").build();
    let change_pass = adw::ButtonRow::builder().title("Change Vault Passphrase…").build();
    let weak = Rc::downgrade(app);
    let dlg = dialog.clone();
    change_pass.connect_activated(move |_| {
        let Some(app) = weak.upgrade() else { return };
        let dlg = dlg.clone();
        glib::spawn_future_local(async move {
            let Some(v) = ask_secrets(
                &app,
                "Change Vault Passphrase",
                &format!("The new passphrase needs at least {} characters.", vault_ffi::vault_passphrase_min_len()),
                &["Current passphrase", "New passphrase", "Repeat new passphrase"],
                "Change",
            )
            .await
            else {
                return;
            };
            if v[1].as_str() != v[2].as_str() {
                return dlg.add_toast(adw::Toast::new("The new passphrases don't match."));
            }
            let (cur, new) = (v[0].to_string(), v[1].to_string());
            let r = app.run("Changing passphrase…", move |e| e.change_vault_passphrase(cur, new)).await;
            dlg.add_toast(adw::Toast::new(&match r {
                Ok(()) => "Vault passphrase changed.".to_string(),
                Err(e) => text::vault_error(&e).unwrap_or_default(),
            }));
        });
    });
    pw.add(&change_pass);
    if current == UnlockMode::KeystoreAppPassword {
        let change_app = adw::ButtonRow::builder().title("Change App Password…").build();
        let weak = Rc::downgrade(app);
        let dlg = dialog.clone();
        change_app.connect_activated(move |_| {
            let Some(app) = weak.upgrade() else { return };
            let dlg = dlg.clone();
            glib::spawn_future_local(async move {
                let Some(v) = ask_secrets(
                    &app,
                    "Change App Password",
                    "Changing the app password needs your vault passphrase.",
                    &["Vault passphrase", "New app password", "Repeat new app password"],
                    "Change",
                )
                .await
                else {
                    return;
                };
                if v[1].as_str() != v[2].as_str() {
                    return dlg.add_toast(adw::Toast::new("The new app passwords don't match."));
                }
                let (pass, new) = (v[0].to_string(), v[1].to_string());
                let r = app.run("Changing app password…", move |e| e.change_app_password(pass, new)).await;
                dlg.add_toast(adw::Toast::new(&match r {
                    Ok(()) => "App password changed.".to_string(),
                    Err(e) => text::vault_error(&e).unwrap_or_default(),
                }));
            });
        });
        pw.add(&change_app);
    }
    page.add(&pw);

    // Backup
    let bk = adw::PreferencesGroup::builder()
        .title("Backup")
        .description("An encrypted file with all accounts, protected by a password you choose.")
        .build();
    let export = adw::ButtonRow::builder().title("Export Encrypted Backup…").build();
    let weak = Rc::downgrade(app);
    let dlg = dialog.clone();
    export.connect_activated(move |_| {
        if let Some(app) = weak.upgrade() {
            glib::spawn_future_local(export_backup(app, dlg.clone()));
        }
    });
    let import = adw::ButtonRow::builder().title("Import Encrypted Backup…").build();
    let weak = Rc::downgrade(app);
    let dlg = dialog.clone();
    import.connect_activated(move |_| {
        if let Some(app) = weak.upgrade() {
            glib::spawn_future_local(import_backup(app, dlg.clone()));
        }
    });
    bk.add(&export);
    bk.add(&import);
    page.add(&bk);

    // Reset
    let danger = adw::PreferencesGroup::builder().title("Reset").build();
    let reset = adw::ButtonRow::builder().title("Delete Vault…").build();
    reset.add_css_class("destructive-action");
    let weak = Rc::downgrade(app);
    let dlg = dialog.clone();
    reset.connect_activated(move |_| {
        if let Some(app) = weak.upgrade() {
            glib::spawn_future_local(reset_vault(app, dlg.clone()));
        }
    });
    danger.add(&reset);
    page.add(&danger);
    page
}

/// `None` = the user cancelled; `Some(Err(""))` = failed silently (cancelled prompt).
async fn change_unlock_mode(app: &Rc<App>, from: UnlockMode, to: UnlockMode) -> Option<Result<(), String>> {
    if to == UnlockMode::Keystore && !text::system_auth_available(app.system_auth()) {
        return Some(Err("System authentication is not available: the polkit policy is not installed.".into()));
    }
    let req = vault_ffi::unlock_change_requirements(from, to);
    let mut fields = Vec::new();
    if req.vault_passphrase {
        fields.push("Vault passphrase");
    }
    if req.new_app_password {
        fields.push("New app password");
        fields.push("Repeat app password");
    }
    let (mut pass, mut app_pw): (Option<Zeroizing<String>>, Option<Zeroizing<String>>) = (None, None);
    if !fields.is_empty() {
        let body = match (req.vault_passphrase, req.new_app_password) {
            (true, true) => "This change needs your vault passphrase and a new app password.".to_string(),
            (true, false) => "This change weakens protection, so it needs your vault passphrase.".to_string(),
            _ => format!("Choose an app password (at least {} characters).", vault_ffi::app_password_min_len()),
        };
        let mut v = ask_secrets(app, "Change Unlocking", &body, &fields, "Apply").await?;
        if req.new_app_password {
            let repeat = v.pop().unwrap();
            let new = v.pop().unwrap();
            if new.as_str() != repeat.as_str() {
                return Some(Err("The app passwords don't match.".into()));
            }
            app_pw = Some(new);
        }
        if req.vault_passphrase {
            pass = v.pop();
        }
    }
    let (p, a) = (pass.map(|p| p.to_string()), app_pw.map(|p| p.to_string()));
    let r = app.run("Changing unlocking…", move |e| e.set_unlock_mode(to, p, a, false)).await;
    Some(r.map_err(|e| text::vault_error(&e).unwrap_or_default()))
}

async fn export_backup(app: Rc<App>, dlg: adw::PreferencesDialog) {
    let Some(v) = ask_secrets(
        &app,
        "Export Encrypted Backup",
        "Choose a password for the backup file. You need it to import the backup.",
        &["Backup password", "Repeat password"],
        "Continue",
    )
    .await
    else {
        return;
    };
    if v[0].as_str() != v[1].as_str() {
        return dlg.add_toast(adw::Toast::new("The passwords don't match."));
    }
    if v[0].chars().count() < vault_ffi::vault_passphrase_min_len() as usize {
        return dlg.add_toast(adw::Toast::new(&format!(
            "Use at least {} characters.",
            vault_ffi::vault_passphrase_min_len()
        )));
    }
    let fd =
        gtk::FileDialog::builder().title("Save Backup").initial_name("desktop2fa-backup.d2fab").modal(true).build();
    let Ok(file) = fd.save_future(Some(app.window())).await else { return };
    let p = v[0].to_string();
    let blob = match app.run("Encrypting backup…", move |e| e.export_encrypted_backup(p)).await {
        Ok(b) => b,
        Err(e) => return dlg.add_toast(adw::Toast::new(&text::vault_error(&e).unwrap_or_default())),
    };
    let r = file
        .replace_contents_future(
            blob,
            None,
            false,
            gio::FileCreateFlags::PRIVATE | gio::FileCreateFlags::REPLACE_DESTINATION,
        )
        .await;
    dlg.add_toast(adw::Toast::new(&match r {
        Ok(_) => "Backup saved.".to_string(),
        Err((_, e)) => format!("Could not save: {}", e.message()),
    }));
}

async fn import_backup(app: Rc<App>, dlg: adw::PreferencesDialog) {
    let fd = gtk::FileDialog::builder().title("Open Backup").modal(true).build();
    let Ok(file) = fd.open_future(Some(app.window())).await else { return };
    let bytes = match file.load_contents_future().await {
        Ok((b, _)) => b.to_vec(),
        Err(e) => return dlg.add_toast(adw::Toast::new(&format!("Could not read: {}", e.message()))),
    };
    let Some(v) =
        ask_secrets(&app, "Import Encrypted Backup", "Enter the backup's password.", &["Backup password"], "Import")
            .await
    else {
        return;
    };
    let p = v[0].to_string();
    let r = app.run("Decrypting backup…", move |e| e.import_encrypted_backup(bytes, p)).await;
    match r {
        Ok(n) => {
            app.refresh_codes();
            dlg.add_toast(adw::Toast::new(&crate::app::imported_message(n as usize)));
        }
        Err(e) => dlg.add_toast(adw::Toast::new(&text::vault_error(&e).unwrap_or_default())),
    }
}

async fn reset_vault(app: Rc<App>, dlg: adw::PreferencesDialog) {
    let d = adw::AlertDialog::new(
        Some("Delete the vault?"),
        Some(
            "All accounts in this vault and its key in your keyring are deleted. You can't undo this. \
             Make sure you can still sign in to your accounts (or have a backup).",
        ),
    );
    d.add_responses(&[("cancel", "Cancel"), ("delete", "Delete Vault")]);
    d.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
    d.set_default_response(Some("cancel"));
    d.set_close_response("cancel");
    if d.choose_future(Some(&dlg)).await != "delete" {
        return;
    }
    let r = app.run("Deleting vault…", |e| e.reset()).await;
    dlg.force_close();
    app.did_lock();
    if let Err(e) = r {
        app.report(&e);
    } else if app.engine.status() == VaultStatus::Uninitialized {
        app.toast("The vault was deleted.");
    }
}
