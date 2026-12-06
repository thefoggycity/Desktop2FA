//! Our connection to Xwayland, for the two things GNOME only allows over X11
//! from an app without a focused window: setting the clipboard (see
//! `security::clipboard`) and ending launch feedback.

use std::cell::RefCell;

use gtk::gdk;
use gtk::prelude::*;

thread_local! {
    /// Opened on first need (`None` inside: unavailable).
    static X11: RefCell<Option<Option<gdk::Display>>> = const { RefCell::new(None) };
}

pub fn default_is_wayland() -> bool {
    gdk::Display::default().is_some_and(|d| d.type_().name().contains("Wayland"))
}

/// The Xwayland display (main thread only).
pub fn display() -> Option<gdk::Display> {
    X11.with(|x| {
        x.borrow_mut()
            .get_or_insert_with(|| {
                let name = std::env::var("DISPLAY").ok().filter(|d| !d.is_empty())?;
                let d = gdk::DisplayManager::get().open_display(Some(&name))?;
                d.type_().name().contains("X11").then_some(d)
            })
            .clone()
    })
}

/// End the launch feedback (busy pointer) the top bar started for a menu
/// click that doesn't show a window (copy, lock, quit). The token is a
/// startup-notification id; showing a window would consume it, otherwise
/// GNOME keeps the pointer busy until its 15 s timeout. GTK's Wayland
/// backend ignores "startup complete" when xdg-activation exists, but while
/// Xwayland runs Mutter issues these ids through X11 startup notification
/// and honours an X11 "remove" message for them.
pub fn end_launch_feedback(token: Option<&str>) {
    let Some(token) = token.filter(|t| !t.is_empty()) else { return };
    if !default_is_wayland() {
        if let Some(d) = gdk::Display::default() {
            #[allow(deprecated)]
            d.notify_startup_complete(token);
        }
        return;
    }
    if let Some(x) = display() {
        #[allow(deprecated)]
        x.notify_startup_complete(token);
        x.flush();
    }
}
