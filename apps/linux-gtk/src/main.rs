//! Desktop 2FA for Linux: GTK4 + libadwaita shell over the shared Rust vault
//! engine (`vault-ffi`'s `VaultEngine`, linked directly, no FFI layer).

mod app;
mod config;
#[cfg(debug_assertions)]
mod debug;
mod dialogs;
mod pages;
mod portal;
mod security;
mod session;
mod settings;
mod text;
mod tray;
mod window;
mod xwayland;

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};

fn main() -> glib::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Usage: desktop2fa [--background] [--vault-dir DIR] [--keystore-service NAME]\n\n\
             --background            start in the top bar without showing the window\n\
             --vault-dir DIR         use another vault folder (development; env D2FA_VAULT_DIR)\n\
             --keystore-service NAME keyring 'service' attribute (development; env D2FA_KEYSTORE_SERVICE)"
        );
        return glib::ExitCode::SUCCESS;
    }
    let cfg = match config::AppConfig::resolve(&args, |k| std::env::var(k).ok()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("desktop2fa: {e}");
            return glib::ExitCode::FAILURE;
        }
    };
    // A development vault runs as its own, non-unique instance so it never
    // talks to (or is mistaken for) the real one.
    let flags = if cfg.is_overridden { gio::ApplicationFlags::NON_UNIQUE } else { gio::ApplicationFlags::empty() };
    let gtk_app = adw::Application::builder().application_id(config::APP_ID).flags(flags).build();

    let state: Rc<RefCell<Option<Rc<app::App>>>> = Rc::new(RefCell::new(None));
    let s = state.clone();
    gtk_app.connect_activate(move |g| {
        let existing = s.borrow().clone();
        match existing {
            Some(app) => app.show_window(),
            None => {
                let app = app::App::new(cfg.clone(), g.clone());
                *s.borrow_mut() = Some(app.clone());
                app.startup();
                app.first_activation();
            }
        }
    });
    // Our own arguments are parsed above; GApplication only sees the program name.
    gtk_app.run_with_args(&[std::env::args().next().unwrap_or_default()])
}
