//! Concealed clipboard: the code is offered with the KDE password-manager
//! hint (`x-kde-passwordManagerHint: secret`, honoured by clipboard managers
//! such as Klipper and several GNOME extensions) and cleared after the
//! configured delay if the clipboard still holds it. Main thread only.
//!
//! GNOME (Wayland) only lets the focused client set the clipboard, so a copy
//! from the top-bar menu (none of our windows focused) is written through
//! Xwayland instead: X11 has no focus rule, and Mutter mirrors the X11
//! clipboard into the Wayland one (which is why `xclip` works there). If
//! there's no Xwayland, [`can_copy_now`] says so and the caller opens the
//! window instead.

use std::cell::RefCell;

use gtk::gdk;
use gtk::glib;
use gtk::prelude::*;

const TEXT_MIME_TYPES: &[&str] = &["text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "STRING", "TEXT"];

/// Clipboard used, our provider on it, and the pending auto-clear timer.
type Ours = (gdk::Clipboard, glib::WeakRef<gdk::ContentProvider>, Option<glib::SourceId>);

thread_local! {
    /// The clipboard and provider we last used (to clear only our own content).
    static OURS: RefCell<Option<Ours>> =
        const { RefCell::new(None) };
    /// Xwayland display, opened on first need (`None` inside: unavailable).
    static X11: RefCell<Option<Option<gdk::Display>>> = const { RefCell::new(None) };
}

fn app_has_focus() -> bool {
    gtk::Window::list_toplevels().into_iter().filter_map(|w| w.downcast::<gtk::Window>().ok()).any(|w| w.is_active())
}

fn default_is_wayland() -> bool {
    gdk::Display::default().is_some_and(|d| d.type_().name().contains("Wayland"))
}

fn x11_display() -> Option<gdk::Display> {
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

/// The clipboard a copy should go to right now.
fn clipboard() -> Option<gdk::Clipboard> {
    if default_is_wayland() && !app_has_focus() {
        if let Some(x) = x11_display() {
            return Some(x.clipboard());
        }
    }
    gdk::Display::default().map(|d| d.clipboard())
}

/// Whether a copy would reach the system clipboard now (false: Wayland, no
/// focused window of ours and no Xwayland).
pub fn can_copy_now() -> bool {
    !default_is_wayland() || app_has_focus() || x11_display().is_some()
}

/// Put `text` on the clipboard, marked secret; clear after `clear_after_secs` (0 = never).
pub fn copy_concealed(text: &str, clear_after_secs: u32) -> Result<(), String> {
    let cb = clipboard().ok_or("no display")?;
    let bytes = glib::Bytes::from(text.as_bytes());
    let mut parts: Vec<gdk::ContentProvider> =
        TEXT_MIME_TYPES.iter().map(|m| gdk::ContentProvider::for_bytes(m, &bytes)).collect();
    parts.push(gdk::ContentProvider::for_bytes("x-kde-passwordManagerHint", &glib::Bytes::from_static(b"secret")));
    let provider = gdk::ContentProvider::new_union(&parts);
    cb.set_content(Some(&provider)).map_err(|e| e.to_string())?;

    let timer = (clear_after_secs > 0).then(|| {
        let weak = provider.downgrade();
        glib::timeout_add_seconds_local_once(clear_after_secs, move || {
            OURS.with(|o| {
                if let Some((_, _, t)) = o.borrow_mut().as_mut() {
                    t.take(); // this timer has fired; don't remove it later
                }
            });
            let cb = OURS.with(|o| o.borrow().as_ref().map(|(c, _, _)| c.clone()));
            if let (Some(cb), Some(p)) = (cb, weak.upgrade()) {
                clear_if_ours(&cb, &p);
            }
        })
    });
    OURS.with(|o| {
        if let Some((_, _, Some(old))) = o.borrow_mut().replace((cb.clone(), provider.downgrade(), timer)) {
            old.remove();
        }
    });
    Ok(())
}

fn clear_if_ours(cb: &gdk::Clipboard, p: &gdk::ContentProvider) {
    if cb.is_local() && cb.content().as_ref() == Some(p) {
        let _ = cb.set_content(None::<&gdk::ContentProvider>);
    }
}

/// Clear the clipboard now if it still holds a code we copied (e.g. on lock).
pub fn clear_now() {
    let ours = OURS.with(|o| {
        o.borrow_mut().take().and_then(|(cb, w, t)| {
            if let Some(t) = t {
                t.remove();
            }
            w.upgrade().map(|p| (cb, p))
        })
    });
    if let Some((cb, p)) = ours {
        clear_if_ours(&cb, &p);
    }
}
