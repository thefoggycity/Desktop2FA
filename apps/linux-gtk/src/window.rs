//! Main window: header bar, page stack, window actions and shortcuts.

use std::rc::Rc;

use adw::prelude::*;
use gtk::{gdk, gio, glib};

use crate::app::{App, Ui};
use crate::config::APP_ID;
use crate::pages::{CodesPage, LockPage, SetPassphrasePage, SetupPage};

pub fn build(app: &Rc<App>) -> Ui {
    // Development runs (cargo run): use the icons from the source tree.
    #[cfg(debug_assertions)]
    if let Some(d) = gdk::Display::default() {
        gtk::IconTheme::for_display(&d).add_search_path(concat!(env!("CARGO_MANIFEST_DIR"), "/data/icons"));
    }
    let window = adw::ApplicationWindow::builder()
        .application(&app.gtk_app)
        .title("Desktop 2FA")
        .default_width(440)
        .default_height(640)
        .width_request(360)
        .height_request(400)
        .icon_name(APP_ID)
        .build();

    // Header
    let header = adw::HeaderBar::new();
    let add_menu = gio::Menu::new();
    add_menu.append(Some("Enter Manually…"), Some("win.add-manual"));
    add_menu.append(Some("Scan QR Code on Screen…"), Some("win.scan-screen"));
    add_menu.append(Some("Import File or QR Image…"), Some("win.import-file"));
    add_menu.append(Some("Paste Link or QR Image"), Some("win.paste"));
    let add_button = gtk::MenuButton::builder()
        .icon_name("list-add-symbolic")
        .tooltip_text("Add Account")
        .menu_model(&add_menu)
        .build();
    header.pack_start(&add_button);
    let search_button =
        gtk::ToggleButton::builder().icon_name("system-search-symbolic").tooltip_text("Search (Ctrl+F)").build();
    header.pack_start(&search_button);

    let main_menu = gio::Menu::new();
    let s1 = gio::Menu::new();
    s1.append(Some("Settings"), Some("win.settings"));
    s1.append(Some("Lock"), Some("win.lock"));
    main_menu.append_section(None, &s1);
    let s2 = gio::Menu::new();
    s2.append(Some("Keyboard Shortcuts"), Some("win.show-help-overlay"));
    s2.append(Some("About Desktop 2FA"), Some("win.about"));
    s2.append(Some("Quit"), Some("app.quit"));
    main_menu.append_section(None, &s2);
    let menu_button = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text("Main Menu")
        .menu_model(&main_menu)
        .build();
    menu_button.set_primary(true);
    header.pack_end(&menu_button);
    let lock_button = gtk::Button::builder()
        .icon_name("system-lock-screen-symbolic")
        .tooltip_text("Lock (Ctrl+L)")
        .action_name("win.lock")
        .build();
    header.pack_end(&lock_button);
    let spinner = adw::Spinner::new();
    spinner.set_visible(false);
    header.pack_end(&spinner);

    let search_entry = gtk::SearchEntry::builder().placeholder_text("Search accounts").hexpand(true).build();
    let search_bar =
        gtk::SearchBar::builder().child(&adw::Clamp::builder().maximum_size(520).child(&search_entry).build()).build();
    search_bar.connect_entry(&search_entry);
    search_bar.set_key_capture_widget(Some(&window));
    search_button.bind_property("active", &search_bar, "search-mode-enabled").bidirectional().build();

    // Pages
    let setup = SetupPage::new(app);
    let lock = LockPage::new(app);
    let set_pass = SetPassphrasePage::new(app);
    let codes = CodesPage::new(app);
    let error_page =
        adw::StatusPage::builder().icon_name("dialog-error-symbolic").title("Desktop 2FA can't start").build();
    let stack = gtk::Stack::builder().transition_type(gtk::StackTransitionType::Crossfade).build();
    stack.add_named(&setup.root, Some("setup"));
    stack.add_named(&lock.root, Some("locked"));
    stack.add_named(&set_pass.root, Some("set-passphrase"));
    stack.add_named(&codes.root, Some("codes"));
    stack.add_named(&error_page, Some("error"));

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.add_top_bar(&search_bar);
    if app.cfg.is_overridden {
        let banner = adw::Banner::new(&format!("Development vault: {}", app.cfg.vault_dir.display()));
        banner.set_revealed(true);
        toolbar.add_top_bar(&banner);
    }
    toolbar.set_content(Some(&stack));
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&toolbar));
    window.set_content(Some(&toasts));

    // Search
    let weak = Rc::downgrade(app);
    search_entry.connect_search_changed(move |e| {
        if let Some(app) = weak.upgrade() {
            app.set_query(&e.text());
        }
    });
    let weak = Rc::downgrade(app);
    search_entry.connect_activate(move |_| {
        if let Some(app) = weak.upgrade() {
            let first = app.state.borrow().codes.first().map(|c| c.account.id.clone());
            if let Some(id) = first {
                app.copy_code(&id);
            }
        }
    });
    let weak = Rc::downgrade(app);
    search_entry.connect_stop_search(move |_| {
        if let Some(app) = weak.upgrade() {
            app.ui().search_bar.set_search_mode(false);
        }
    });

    // Activity (auto-lock) — capture phase so every interaction counts.
    let note = {
        let weak = Rc::downgrade(app);
        move || {
            if let Some(app) = weak.upgrade() {
                app.note_activity();
            }
        }
    };
    let keys = gtk::EventControllerKey::new();
    keys.set_propagation_phase(gtk::PropagationPhase::Capture);
    let n = note.clone();
    keys.connect_key_pressed(move |_, _, _, _| {
        n();
        glib::Propagation::Proceed
    });
    window.add_controller(keys);
    let click = gtk::GestureClick::new();
    click.set_propagation_phase(gtk::PropagationPhase::Capture);
    let n = note.clone();
    click.connect_pressed(move |_, _, _, _| n());
    window.add_controller(click);
    let motion = gtk::EventControllerMotion::new();
    motion.set_propagation_phase(gtk::PropagationPhase::Capture);
    motion.connect_motion(move |_, _, _| note());
    window.add_controller(motion);

    // Drop files, images or links onto the window to import them.
    let drop = gtk::DropTarget::new(glib::Type::INVALID, gdk::DragAction::COPY);
    drop.set_types(&[gdk::FileList::static_type(), gdk::Texture::static_type(), String::static_type()]);
    let weak = Rc::downgrade(app);
    drop.connect_drop(move |_, value, _, _| {
        let Some(app) = weak.upgrade() else { return false };
        if !app.is_ready() {
            return false;
        }
        if let Ok(files) = value.get::<gdk::FileList>() {
            for f in files.files() {
                app.import_file(f);
            }
            true
        } else if let Ok(t) = value.get::<gdk::Texture>() {
            app.import_texture(&t);
            true
        } else if let Ok(s) = value.get::<String>() {
            app.import_text(zeroize::Zeroizing::new(s), "dropped text");
            true
        } else {
            false
        }
    });
    window.add_controller(drop);

    // Closing hides the window while the indicator is there, unless the user
    // chose to quit on close.
    let weak = Rc::downgrade(app);
    window.connect_close_request(move |w| {
        let Some(app) = weak.upgrade() else { return glib::Propagation::Proceed };
        if app.prefs.borrow().quit_on_close || !app.tray_available() {
            app.quit();
            glib::Propagation::Proceed
        } else {
            w.set_visible(false);
            glib::Propagation::Stop
        }
    });

    window.set_help_overlay(Some(&shortcuts_window()));

    Ui {
        window,
        toasts,
        stack,
        content: toolbar.upcast(),
        add_button,
        search_button,
        lock_button,
        spinner,
        search_bar,
        search_entry,
        error_page,
        setup,
        lock,
        set_pass,
        codes,
    }
}

fn shortcuts_window() -> gtk::ShortcutsWindow {
    let section = gtk::ShortcutsSection::builder().build();
    let group = gtk::ShortcutsGroup::builder().title("General").build();
    for (title, accel) in [
        ("Search", "<Ctrl>F"),
        ("Copy the first result", "Return"),
        ("Add account manually", "<Ctrl>N"),
        ("Lock", "<Ctrl>L"),
        ("Settings", "<Ctrl>comma"),
        ("Close window", "<Ctrl>W"),
        ("Quit", "<Ctrl>Q"),
    ] {
        group.add_shortcut(&gtk::ShortcutsShortcut::builder().title(title).accelerator(accel).build());
    }
    section.add_group(&group);
    let w = gtk::ShortcutsWindow::builder().modal(true).build();
    w.add_section(&section);
    w
}

type AppAction = Box<dyn Fn(&Rc<App>)>;
type IdAction = Box<dyn Fn(&Rc<App>, String)>;

pub fn install_actions(app: &Rc<App>) {
    let window = app.window().clone();
    let add = |name: &str, f: AppAction| {
        let a = gio::SimpleAction::new(name, None);
        let weak = Rc::downgrade(app);
        a.connect_activate(move |_, _| {
            if let Some(app) = weak.upgrade() {
                f(&app);
            }
        });
        window.add_action(&a);
    };
    add("lock", Box::new(|app| app.lock()));
    add("settings", Box::new(crate::settings::present));
    add("about", Box::new(about));
    add("add-manual", Box::new(crate::dialogs::add_manual));
    add("scan-screen", Box::new(|app| app.scan_screen()));
    add("paste", Box::new(|app| app.paste_import()));
    add(
        "search",
        Box::new(|app| {
            if app.is_ready() {
                app.ui().search_bar.set_search_mode(true);
                app.ui().search_entry.grab_focus();
            }
        }),
    );
    add(
        "import-file",
        Box::new(|app| {
            let app = app.clone();
            glib::spawn_future_local(async move {
                let filter = gtk::FileFilter::new();
                filter.set_name(Some("QR images, 2FAS backups and link lists"));
                for p in ["*.2fas", "*.json", "*.txt", "*.png", "*.jpg", "*.jpeg", "*.webp", "*.gif", "*.bmp"] {
                    filter.add_pattern(p);
                }
                let filters = gio::ListStore::new::<gtk::FileFilter>();
                filters.append(&filter);
                let d = gtk::FileDialog::builder().title("Import").modal(true).filters(&filters).build();
                if let Ok(f) = d.open_future(Some(app.window())).await {
                    if app.is_ready() {
                        app.import_file(f);
                    }
                }
            });
        }),
    );

    // Per-account actions, parameter = account id.
    let add_id = |name: &str, f: IdAction| {
        let a = gio::SimpleAction::new(name, Some(glib::VariantTy::STRING));
        let weak = Rc::downgrade(app);
        a.connect_activate(move |_, p| {
            if let (Some(app), Some(id)) = (weak.upgrade(), p.and_then(|p| p.str().map(str::to_owned))) {
                f(&app, id);
            }
        });
        window.add_action(&a);
    };
    add_id("copy", Box::new(|app, id| app.copy_code(&id)));
    add_id("toggle-pin", Box::new(|app, id| crate::dialogs::toggle_pin(app, &id)));
    add_id("move-up", Box::new(|app, id| crate::dialogs::move_account(app, &id, -1)));
    add_id("move-down", Box::new(|app, id| crate::dialogs::move_account(app, &id, 1)));
    add_id("edit", Box::new(|app, id| crate::dialogs::edit_account(app, &id)));
    add_id("export", Box::new(|app, id| crate::dialogs::export_account(app, &id)));
    add_id("delete", Box::new(|app, id| crate::dialogs::delete_account(app, &id)));

    let quit = gio::SimpleAction::new("quit", None);
    let weak = Rc::downgrade(app);
    quit.connect_activate(move |_, _| {
        if let Some(app) = weak.upgrade() {
            app.quit();
        }
    });
    app.gtk_app.add_action(&quit);

    let g = &app.gtk_app;
    g.set_accels_for_action("win.lock", &["<Ctrl>L"]);
    g.set_accels_for_action("win.settings", &["<Ctrl>comma"]);
    g.set_accels_for_action("win.search", &["<Ctrl>F"]);
    g.set_accels_for_action("win.add-manual", &["<Ctrl>N"]);
    g.set_accels_for_action("window.close", &["<Ctrl>W"]);
    g.set_accels_for_action("app.quit", &["<Ctrl>Q"]);
    g.set_accels_for_action("win.show-help-overlay", &["<Ctrl>question"]);
}

fn about(app: &Rc<App>) {
    let d = adw::AboutDialog::builder()
        .application_name("Desktop 2FA")
        .application_icon(APP_ID)
        .version(env!("CARGO_PKG_VERSION"))
        .comments("Two-factor codes (TOTP/HOTP) in an encrypted vault.")
        .license_type(gtk::License::MitX11)
        .build();
    d.add_legal_section(
        "Vault",
        Some(&format!("{}\nEngine {}", app.cfg.vault_path().display(), vault_ffi::vault_core_version())),
        gtk::License::Custom,
        None,
    );
    d.present(Some(app.window()));
}

/// Tray icon: our symbolic icon when installed, otherwise a stock one.
pub fn tray_icon_name() -> String {
    let own = format!("{APP_ID}-symbolic");
    gdk::Display::default()
        .map(|d| gtk::IconTheme::for_display(&d))
        .filter(|t| t.has_icon(&own))
        .map(|_| own)
        .unwrap_or_else(|| "security-high-symbolic".into())
}

/// Seconds left as a fraction of the period (1.0 = fresh).
pub fn fraction(remaining: u32, period: u32) -> f64 {
    if period == 0 {
        0.0
    } else {
        (f64::from(remaining) / f64::from(period)).clamp(0.0, 1.0)
    }
}
