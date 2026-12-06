//! Screen-region QR capture through xdg-desktop-portal (`Screenshot`,
//! interactive), which works on Wayland: the desktop shows its own
//! screenshot UI and the user picks the area. The image file the portal
//! writes for us is deleted right after it is read (it may show a secret).

use std::collections::HashMap;

use gtk::glib::{self, Variant};
use gtk::prelude::*;
use gtk::{gdk, gio};

const PORTAL_NAME: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";

/// Outcome of a capture: `Ok(None)` = the user cancelled.
pub async fn capture_screen() -> Result<Option<gdk::Texture>, String> {
    let bus = gio::bus_get_future(gio::BusType::Session).await.map_err(|e| e.to_string())?;
    let sender = bus.unique_name().ok_or("no D-Bus name")?.trim_start_matches(':').replace('.', "_");
    let token = format!("d2fa{}", glib::random_int());
    let request_path = format!("{PORTAL_PATH}/request/{sender}/{token}");

    let (tx, rx) = async_channel::bounded::<(u32, HashMap<String, Variant>)>(1);
    // Subscribe before calling, so the response can't be missed.
    let _sub = bus.subscribe_to_signal(
        Some(PORTAL_NAME),
        Some("org.freedesktop.portal.Request"),
        Some("Response"),
        Some(&request_path),
        None,
        gio::DBusSignalFlags::NONE,
        move |s| {
            if let Some(r) = s.parameters.get::<(u32, HashMap<String, Variant>)>() {
                let _ = tx.try_send(r);
            }
        },
    );
    let mut options: HashMap<&str, Variant> = HashMap::new();
    options.insert("handle_token", token.to_variant());
    options.insert("interactive", true.to_variant());
    options.insert("modal", true.to_variant());
    bus.call_future(
        Some(PORTAL_NAME),
        PORTAL_PATH,
        "org.freedesktop.portal.Screenshot",
        "Screenshot",
        Some(&("", options).to_variant()),
        Some(glib::VariantTy::new("(o)").unwrap()),
        gio::DBusCallFlags::NONE,
        -1,
    )
    .await
    .map_err(|e| format!("screenshot portal: {e}"))?;

    let (code, results) = rx.recv().await.map_err(|_| "no answer from the screenshot portal")?;
    match code {
        0 => {}
        1 => return Ok(None),
        _ => return Err("the screenshot failed".into()),
    }
    let uri = results.get("uri").and_then(|v| v.str()).ok_or("the portal returned no image")?.to_owned();
    let file = gio::File::for_uri(&uri);
    let texture = gdk::Texture::from_file(&file).map_err(|e| e.to_string());
    let _ = file.delete(None::<&gio::Cancellable>);
    texture.map(Some)
}

/// RGBA8 pixels of `texture` (for `VaultEngine::import_qr_rgba`).
pub fn texture_rgba(texture: &gdk::Texture) -> (u32, u32, Vec<u8>) {
    let (w, h) = (texture.width() as u32, texture.height() as u32);
    let mut d = gdk::TextureDownloader::new(texture);
    d.set_format(gdk::MemoryFormat::R8g8b8a8);
    let (bytes, stride) = d.download_bytes();
    let row = w as usize * 4;
    let mut out = Vec::with_capacity(row * h as usize);
    for y in 0..h as usize {
        out.extend_from_slice(&bytes[y * stride..y * stride + row]);
    }
    (w, h, out)
}
