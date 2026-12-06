//! Debug builds only: a scripted tour through the real UI that saves PNG
//! snapshots of the window (`--debug-snapshot DIR`, which also requires an
//! explicit `--vault-dir`). Runs best in a headless compositor, e.g.
//! `weston --backend=headless --socket=d2fa-test`. Uses passphrase-only
//! mode, so it never touches the keyring or polkit.

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gtk::glib;
use vault_ffi::UnlockMode;
use zeroize::Zeroizing;

use crate::app::App;

const PASS: &str = "debug passphrase";
const URIS: &[&str] = &[
    "otpauth://totp/GitHub:octocat@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
    "otpauth://totp/Google:someone@gmail.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Google&digits=6",
    "otpauth://totp/Fastmail:me@fastmail.com?secret=KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ&issuer=Fastmail&digits=8",
    "otpauth://hotp/Example:counter?secret=MFRGGZDFMZTWQ2LK&issuer=Example&counter=3",
    "otpauth://totp/Steam:gamer?secret=JBSWY3DPEHPK3PXP&issuer=Steam&encoder=steam",
];

pub fn snapshot(window: &impl IsA<gtk::Widget>, path: &Path) -> Result<(), String> {
    let w = window.as_ref();
    let (width, height) = (w.width(), w.height());
    let paintable = gtk::WidgetPaintable::new(Some(w));
    let snap = gtk::Snapshot::new();
    paintable.snapshot(&snap, f64::from(width), f64::from(height));
    let node = snap.to_node().ok_or("nothing rendered")?;
    let renderer = w.native().and_then(|n| n.renderer()).ok_or("no renderer")?;
    let tex = renderer.render_texture(node, None);
    tex.save_to_png(path).map_err(|e| e.to_string())
}

/// Debug builds, development vaults only: unlock with `D2FA_DEBUG_PASSPHRASE`
/// at startup, for poking at the top-bar menu without typing.
pub fn unlock_from_env(app: &Rc<App>) {
    let Ok(pass) = std::env::var("D2FA_DEBUG_PASSPHRASE") else { return };
    if !app.cfg.is_overridden || app.status() != vault_ffi::VaultStatus::Locked {
        return;
    }
    let app = app.clone();
    glib::spawn_future_local(async move {
        if let Err(e) = app.unlock_with_passphrase(Zeroizing::new(pass), false).await {
            eprintln!("debug unlock failed: {e}");
        }
    });
}

async fn pause(ms: u64) {
    glib::timeout_future(Duration::from_millis(ms)).await;
}

pub fn start(app: &Rc<App>, dir: PathBuf) {
    let app = app.clone();
    glib::spawn_future_local(async move {
        if let Err(e) = tour(&app, &dir).await {
            eprintln!("debug tour failed: {e}");
        }
        app.quit();
    });
}

async fn tour(app: &Rc<App>, dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut n = 0;
    let mut shot = |name: &str| {
        n += 1;
        let p = dir.join(format!("{n:02}-{name}.png"));
        let r = snapshot(app.window(), &p);
        eprintln!("snapshot {} {:?}", p.display(), r);
    };
    pause(1200).await;
    if app.engine.status() == vault_ffi::VaultStatus::Uninitialized {
        shot("setup");
        app.ui().setup.root.vadjustment().set_value(10_000.0);
        pause(300).await;
        shot("setup-bottom");
        app.setup(Zeroizing::new(PASS.into()), UnlockMode::PassphraseOnly, None).await?;
        pause(300).await;
        shot("empty");
        for u in URIS {
            app.engine.import_uri(u.to_string()).map_err(|e| e.to_string())?;
        }
        let id = app.engine.list_codes(crate::app::now_unix(), None).map_err(|e| e.to_string())?[1].account.id.clone();
        app.engine
            .update_account(id, vault_ffi::AccountPatch { pinned: Some(true), ..Default::default() })
            .map_err(|e| e.to_string())?;
        app.refresh_codes();
    } else if app.status() == vault_ffi::VaultStatus::Locked {
        app.unlock_with_passphrase(Zeroizing::new(PASS.into()), false).await?;
    }
    pause(500).await;
    shot("codes");

    // Wait until a code is in its last 5 s to show the "next code" hint.
    for _ in 0..31 {
        if app.state.borrow().codes.iter().any(|c| c.next_code.is_some()) {
            break;
        }
        pause(1000).await;
    }
    shot("codes-next");

    app.ui().search_bar.set_search_mode(true);
    app.ui().search_entry.set_text("goo");
    pause(500).await;
    shot("search");
    app.ui().search_entry.set_text("");
    app.ui().search_bar.set_search_mode(false);

    gtk::prelude::WidgetExt::activate_action(app.window(), "win.add-manual", None).ok();
    pause(700).await;
    shot("add-manual");
    close_dialogs(app);

    gtk::prelude::WidgetExt::activate_action(app.window(), "win.settings", None).ok();
    pause(700).await;
    shot("settings-general");
    if let Some(d) = app.window().visible_dialog().and_downcast::<adw::PreferencesDialog>() {
        d.set_visible_page_name("");
        if let Some(p) = find_pages(&d).get(1) {
            d.set_visible_page(p);
        }
        pause(500).await;
        shot("settings-security");
    }
    close_dialogs(app);

    let first = app.state.borrow().codes.first().map(|c| c.account.id.clone()).unwrap();
    crate::dialogs::stage_import(
        app,
        Zeroizing::new(URIS.join("\n") + "\notpauth://totp/New:one?secret=ONSWG4TFOQ&issuer=Newco"),
        "links.txt".into(),
    );
    pause(1000).await;
    shot("import-pick");
    close_dialogs(app);

    crate::dialogs::delete_account(app, &first);
    pause(700).await;
    shot("delete-confirm");
    close_dialogs(app);

    app.lock();
    pause(500).await;
    shot("locked");
    Ok(())
}

fn find_pages(d: &adw::PreferencesDialog) -> Vec<adw::PreferencesPage> {
    let mut out = Vec::new();
    let mut stack = vec![d.clone().upcast::<gtk::Widget>()];
    while let Some(w) = stack.pop() {
        if let Ok(p) = w.clone().downcast::<adw::PreferencesPage>() {
            out.push(p);
            continue;
        }
        let mut c = w.first_child();
        while let Some(ch) = c {
            stack.push(ch.clone());
            c = ch.next_sibling();
        }
    }
    out.reverse();
    out
}

fn close_dialogs(app: &Rc<App>) {
    while let Some(d) = app.window().visible_dialog() {
        d.force_close();
    }
}
