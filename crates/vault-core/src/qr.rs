//! QR decoding from RGBA bitmaps (e.g. screen captures) using `rqrr`.

use crate::error::{CoreError, Result};

/// Decode all QR codes in an RGBA8 image. Returns their text contents.
/// Transparent pixels are composited over white.
pub fn decode_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<String>> {
    let (w, h) = (width as usize, height as usize);
    let expected = w
        .checked_mul(h)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| CoreError::InvalidInput("image too large".into()))?;
    if w == 0 || h == 0 || rgba.len() != expected {
        return Err(CoreError::InvalidInput(format!(
            "RGBA buffer length {} does not match {width}x{height}x4",
            rgba.len()
        )));
    }
    let luma = |x: usize, y: usize| -> u8 {
        let i = (y * w + x) * 4;
        let (r, g, b, a) = (rgba[i] as u32, rgba[i + 1] as u32, rgba[i + 2] as u32, rgba[i + 3] as u32);
        let l = (r * 299 + g * 587 + b * 114) / 1000;
        ((l * a + 255 * (255 - a)) / 255) as u8
    };
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, luma);
    let grids = img.detect_grids();
    let mut out = Vec::new();
    for g in grids {
        if let Ok((_meta, content)) = g.decode() {
            out.push(content);
        }
    }
    if out.is_empty() {
        return Err(CoreError::QrNotFound);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(text: &str, scale: usize, quiet: usize) -> (u32, u32, Vec<u8>) {
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let n = code.width();
        let colors = code.to_colors();
        let size = (n + 2 * quiet) * scale;
        let mut rgba = vec![255u8; size * size * 4];
        for y in 0..n {
            for x in 0..n {
                if colors[y * n + x] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = (x + quiet) * scale + dx;
                            let py = (y + quiet) * scale + dy;
                            let i = (py * size + px) * 4;
                            rgba[i..i + 3].copy_from_slice(&[0, 0, 0]);
                        }
                    }
                }
            }
        }
        (size as u32, size as u32, rgba)
    }

    #[test]
    fn decodes_generated_qr() {
        let uri = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        let (w, h, rgba) = render(uri, 4, 4);
        assert_eq!(decode_rgba(w, h, &rgba).unwrap(), vec![uri.to_string()]);
    }

    #[test]
    fn blank_image_has_no_qr() {
        let rgba = vec![255u8; 64 * 64 * 4];
        assert_eq!(decode_rgba(64, 64, &rgba).unwrap_err(), CoreError::QrNotFound);
        assert!(decode_rgba(64, 64, &rgba[..10]).is_err());
    }
}
