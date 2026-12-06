//! Screen lock / sleep / user switch notifications:
//! * `org.gnome.ScreenSaver.ActiveChanged(true)` on the session bus (GNOME;
//!   also fires when switching users),
//! * `org.freedesktop.ScreenSaver.ActiveChanged(true)` (KDE and others),
//! * logind `PrepareForSleep(true)` and our session's `Lock` on the system bus.

use gtk::gio;
use gtk::glib;
use gtk::prelude::*;

/// Keeps the subscriptions alive; dropping it unsubscribes.
pub struct SessionWatch {
    _subs: Vec<gio::SignalSubscription>,
}

pub fn watch(on_lock: impl Fn(&'static str) + Clone + 'static) -> SessionWatch {
    let mut subs = Vec::new();
    if let Ok(bus) = gio::bus_get_sync(gio::BusType::Session, None::<&gio::Cancellable>) {
        for iface in ["org.gnome.ScreenSaver", "org.freedesktop.ScreenSaver"] {
            let f = on_lock.clone();
            subs.push(bus.subscribe_to_signal(
                None,
                Some(iface),
                Some("ActiveChanged"),
                None,
                None,
                gio::DBusSignalFlags::NONE,
                move |s| {
                    if s.parameters.get::<(bool,)>() == Some((true,)) {
                        f("screen locked");
                    }
                },
            ));
        }
    }
    if let Ok(bus) = gio::bus_get_sync(gio::BusType::System, None::<&gio::Cancellable>) {
        let f = on_lock.clone();
        subs.push(bus.subscribe_to_signal(
            Some("org.freedesktop.login1"),
            Some("org.freedesktop.login1.Manager"),
            Some("PrepareForSleep"),
            Some("/org/freedesktop/login1"),
            None,
            gio::DBusSignalFlags::NONE,
            move |s| {
                if s.parameters.get::<(bool,)>() == Some((true,)) {
                    f("system sleep");
                }
            },
        ));
        if let Some(path) = own_session_path(&bus) {
            let f = on_lock.clone();
            subs.push(bus.subscribe_to_signal(
                Some("org.freedesktop.login1"),
                Some("org.freedesktop.login1.Session"),
                Some("Lock"),
                Some(&path),
                None,
                gio::DBusSignalFlags::NONE,
                move |_| f("session locked"),
            ));
        }
    }
    SessionWatch { _subs: subs }
}

/// logind object path of the session we run in (by XDG_SESSION_ID, else by PID;
/// the latter fails when started from a systemd user unit outside the session).
fn own_session_path(bus: &gio::DBusConnection) -> Option<String> {
    let call = |method: &str, args: glib::Variant| {
        bus.call_sync(
            Some("org.freedesktop.login1"),
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            method,
            Some(&args),
            Some(glib::VariantTy::new("(o)").unwrap()),
            gio::DBusCallFlags::NONE,
            3000,
            None::<&gio::Cancellable>,
        )
        .ok()
        .and_then(|r| r.child_value(0).str().map(str::to_owned))
    };
    std::env::var("XDG_SESSION_ID")
        .ok()
        .and_then(|id| call("GetSession", (id,).to_variant()))
        .or_else(|| call("GetSessionByPID", (std::process::id(),).to_variant()))
}
