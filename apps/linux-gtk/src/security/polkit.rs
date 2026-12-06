//! System authentication through polkit: `CheckAuthorization` for our own
//! process with user interaction allowed. The action uses `auth_self` (never
//! `_keep`), so every check shows the desktop's polkit dialog, which uses the
//! `polkit-1` PAM stack (login password, plus fingerprint when fprintd is
//! enrolled and enabled in PAM).
//!
//! This is an in-app gate, like Touch ID on macOS: it decides whether this
//! app reads the key from the keyring. It is not encryption.

use std::collections::HashMap;

use gtk::gio;
use gtk::glib::{self, Variant};
use gtk::prelude::*;

pub const UNLOCK_ACTION: &str = "local.desktop2fa.app.unlock";

const AUTHORITY_NAME: &str = "org.freedesktop.PolicyKit1";
const AUTHORITY_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const AUTHORITY_IFACE: &str = "org.freedesktop.PolicyKit1.Authority";
/// `CheckAuthorizationFlags.AllowUserInteraction`.
const ALLOW_USER_INTERACTION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Authorized,
    /// The user closed the dialog.
    Dismissed,
    /// Wrong password, no agent, or denied by policy.
    Denied,
}

fn system_bus() -> Result<gio::DBusConnection, String> {
    gio::bus_get_sync(gio::BusType::System, None::<&gio::Cancellable>).map_err(|e| e.to_string())
}

/// Whether polkit knows `action_id` (the policy file is installed).
pub fn action_registered(action_id: &str) -> bool {
    let Ok(bus) = system_bus() else { return false };
    let Ok(reply) = bus.call_sync(
        Some(AUTHORITY_NAME),
        AUTHORITY_PATH,
        AUTHORITY_IFACE,
        "EnumerateActions",
        Some(&("",).to_variant()),
        Some(glib::VariantTy::new("(a(ssssssuuua{ss}))").unwrap()),
        gio::DBusCallFlags::NONE,
        5000,
        None::<&gio::Cancellable>,
    ) else {
        return false;
    };
    let actions = reply.child_value(0);
    (0..actions.n_children()).any(|i| actions.child_value(i).child_value(0).str() == Some(action_id))
}

/// Start time of our process in clock ticks since boot (field 22 of
/// /proc/self/stat), which polkit uses to pin the subject to this process.
fn process_start_time() -> Result<u64, String> {
    let stat = std::fs::read_to_string("/proc/self/stat").map_err(|e| e.to_string())?;
    // The command name (field 2) is in parentheses and may contain spaces.
    let rest = stat.rsplit_once(')').map(|(_, r)| r).ok_or("unexpected /proc/self/stat")?;
    // `rest` starts at field 3, so field 22 is index 19.
    rest.split_whitespace().nth(19).and_then(|s| s.parse().ok()).ok_or_else(|| "no start time".into())
}

/// Ask polkit whether this process may perform `action_id`, showing the
/// authentication dialog. Blocks until the user answers: call off the main
/// thread.
pub fn check_authorization(action_id: &str) -> Result<AuthOutcome, String> {
    let bus = system_bus()?;
    let mut subject: HashMap<String, Variant> = HashMap::new();
    subject.insert("pid".into(), std::process::id().to_variant());
    subject.insert("start-time".into(), process_start_time()?.to_variant());
    // SAFETY: getuid never fails.
    subject.insert("uid".into(), (unsafe { libc_getuid() } as i32).to_variant());
    let details: HashMap<String, String> = HashMap::new();
    let params = (("unix-process", subject), action_id, details, ALLOW_USER_INTERACTION, "").to_variant();
    let reply = bus
        .call_sync(
            Some(AUTHORITY_NAME),
            AUTHORITY_PATH,
            AUTHORITY_IFACE,
            "CheckAuthorization",
            Some(&params),
            Some(glib::VariantTy::new("((bba{ss}))").unwrap()),
            gio::DBusCallFlags::ALLOW_INTERACTIVE_AUTHORIZATION,
            i32::MAX, // the user may take a while
            None::<&gio::Cancellable>,
        )
        .map_err(|e| e.to_string())?;
    let (authorized, _challenge, details) =
        reply.child_value(0).get::<(bool, bool, HashMap<String, String>)>().ok_or("unexpected polkit reply")?;
    Ok(if authorized {
        AuthOutcome::Authorized
    } else if details.get("polkit.dismissed").map(String::as_str) == Some("true") {
        AuthOutcome::Dismissed
    } else {
        AuthOutcome::Denied
    })
}

/// Whether the current user has a fingerprint enrolled in fprintd (for the
/// label only; the PAM stack decides what the dialog actually accepts).
pub fn fingerprint_enrolled() -> bool {
    let Ok(bus) = system_bus() else { return false };
    let call = |path: &str, iface: &str, method: &str, args: Option<&Variant>, ty: &str| {
        bus.call_sync(
            Some("net.reactivated.Fprint"),
            path,
            iface,
            method,
            args,
            Some(glib::VariantTy::new(ty).unwrap()),
            gio::DBusCallFlags::NONE,
            3000,
            None::<&gio::Cancellable>,
        )
        .ok()
    };
    let Some(dev) =
        call("/net/reactivated/Fprint/Manager", "net.reactivated.Fprint.Manager", "GetDefaultDevice", None, "(o)")
    else {
        return false;
    };
    let Some(path) = dev.child_value(0).str().map(str::to_owned) else { return false };
    call(&path, "net.reactivated.Fprint.Device", "ListEnrolledFingers", Some(&("",).to_variant()), "(as)")
        .is_some_and(|r| r.child_value(0).n_children() > 0)
}

extern "C" {
    #[link_name = "getuid"]
    fn libc_getuid() -> u32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_own_start_time() {
        assert!(process_start_time().unwrap() > 0);
    }
}
