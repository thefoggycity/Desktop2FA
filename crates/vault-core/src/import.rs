//! File import: 2FAS `.2fas` JSON backups (plain or password protected) and
//! plain-text lists of `otpauth://` / `otpauth-migration://` URIs.
//!
//! 2FAS field semantics follow the Watch2FA reference `Parser.kt`:
//! `issuer = otp.issuer ?: name ?: "Unknown"`, `label = otp.account ?: ""`,
//! defaults SHA1 / 6 digits / 30 s, services with a blank secret are skipped.
//! Additionally `otp.tokenType` (TOTP/HOTP/STEAM) and `otp.counter` are honoured.
//!
//! Encrypted 2FAS backups (`servicesEncrypted`), as implemented by the 2FAS
//! Android app (`core/cipher`): `"<b64 ciphertext||tag>:<b64 salt>:<b64 iv>"`,
//! key = PBKDF2-HMAC-SHA256(password, salt, 10 000 iterations, 32 bytes),
//! cipher = AES-256-GCM (128-bit tag appended, 12-byte IV); the plaintext is a
//! JSON array with the same schema as `services`.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::model::{HashAlgorithm, ImportedAccount, OtpParams, OtpType};
use crate::{otp, uri};

pub const TWOFAS_PBKDF2_ITERATIONS: u32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    TwoFas,
    TwoFasEncrypted,
    UriList,
}

fn unsupported(msg: impl Into<String>) -> CoreError {
    CoreError::ImportUnsupported(msg.into())
}

/// Detect the format of `content` without decrypting anything.
pub fn detect(content: &str) -> Result<ImportFormat> {
    let t = content.trim_start_matches('\u{feff}').trim();
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).map_err(|e| unsupported(format!("invalid JSON: {e}")))?;
        return detect_json(&v);
    }
    if t.lines().any(|l| l.trim().to_ascii_lowercase().starts_with("otpauth")) {
        return Ok(ImportFormat::UriList);
    }
    Err(unsupported("unrecognised file: expected a 2FAS backup or otpauth:// URIs"))
}

fn detect_json(v: &Value) -> Result<ImportFormat> {
    let obj = v.as_object().ok_or_else(|| unsupported("JSON root is not an object"))?;
    match obj.get("servicesEncrypted") {
        Some(Value::String(s)) if !s.trim().is_empty() => return Ok(ImportFormat::TwoFasEncrypted),
        _ => {}
    }
    if obj.contains_key("services") {
        return Ok(ImportFormat::TwoFas);
    }
    Err(unsupported("JSON file is not a 2FAS backup (no services field)"))
}

/// Parse an import file. `password` is only used for encrypted 2FAS backups.
pub fn parse_import(content: &str, password: Option<&str>) -> Result<Vec<ImportedAccount>> {
    let t = content.trim_start_matches('\u{feff}').trim();
    match detect(t)? {
        ImportFormat::UriList => parse_uri_list(t),
        ImportFormat::TwoFas => {
            let v: Value = serde_json::from_str(t).map_err(|e| unsupported(format!("invalid JSON: {e}")))?;
            let services = match v.get("services") {
                Some(Value::Array(a)) => a.as_slice(),
                Some(Value::Null) | None => &[],
                Some(_) => return Err(unsupported("2FAS services is not an array")),
            };
            parse_2fas_services(services)
        }
        ImportFormat::TwoFasEncrypted => {
            let v: Value = serde_json::from_str(t).map_err(|e| unsupported(format!("invalid JSON: {e}")))?;
            let enc = v.get("servicesEncrypted").and_then(Value::as_str).unwrap_or_default();
            let password = match password {
                Some(p) if !p.is_empty() => p,
                _ => return Err(CoreError::ImportPasswordRequired),
            };
            let plain = decrypt_2fas(enc, password)?;
            let arr: Value = serde_json::from_slice(&plain)
                .map_err(|e| unsupported(format!("decrypted 2FAS services are not JSON: {e}")))?;
            let services = arr.as_array().ok_or_else(|| unsupported("decrypted 2FAS services are not an array"))?;
            parse_2fas_services(services)
        }
    }
}

fn parse_uri_list(t: &str) -> Result<Vec<ImportedAccount>> {
    let mut out = Vec::new();
    for (n, line) in t.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let accts = uri::parse_any(line).map_err(|e| unsupported(format!("line {}: {e}", n + 1)))?;
        out.extend(accts);
    }
    if out.is_empty() {
        return Err(unsupported("no otpauth:// URIs found"));
    }
    Ok(out)
}

fn str_field<'a>(v: Option<&'a Value>, key: &str) -> Option<&'a str> {
    v?.get(key)?.as_str()
}

fn int_field(v: Option<&Value>, key: &str) -> Option<i64> {
    let f = v?.get(key)?;
    f.as_i64().or_else(|| f.as_str().and_then(|s| s.trim().parse().ok()))
}

fn non_blank(s: Option<&str>) -> Option<&str> {
    s.map(str::trim).filter(|s| !s.is_empty())
}

/// Convert 2FAS `services[]` entries.
pub fn parse_2fas_services(services: &[Value]) -> Result<Vec<ImportedAccount>> {
    let mut out = Vec::new();
    for (i, s) in services.iter().enumerate() {
        let secret_str = match s.get("secret").and_then(Value::as_str) {
            Some(sec) if !sec.trim().is_empty() => Zeroizing::new(sec.to_string()),
            _ => continue, // reference: blank secret => skipped
        };
        let otp_obj = s.get("otp").filter(|o| o.is_object());
        let name = s.get("name").and_then(Value::as_str);
        let issuer = non_blank(str_field(otp_obj, "issuer")).or(non_blank(name)).unwrap_or("Unknown").to_string();
        let label = str_field(otp_obj, "account").unwrap_or("").trim().to_string();
        let otp_type = match str_field(otp_obj, "tokenType").map(|t| t.trim().to_ascii_uppercase()) {
            None => OtpType::Totp,
            Some(t) if t == "TOTP" || t.is_empty() => OtpType::Totp,
            Some(t) if t == "HOTP" => OtpType::Hotp,
            Some(t) if t == "STEAM" => OtpType::Steam,
            Some(t) => return Err(unsupported(format!("service {i} ({issuer}): unsupported tokenType {t}"))),
        };
        // Reference app falls back to SHA1 for unknown algorithm names.
        let algorithm = str_field(otp_obj, "algorithm").and_then(HashAlgorithm::parse).unwrap_or(HashAlgorithm::Sha1);
        let digits = int_field(otp_obj, "digits").unwrap_or(if otp_type == OtpType::Steam { 5 } else { 6 });
        let period = int_field(otp_obj, "period").unwrap_or(30);
        let counter = int_field(otp_obj, "counter").unwrap_or(0);
        let mut params = OtpParams {
            otp_type,
            algorithm,
            digits: u8::try_from(digits).unwrap_or(0),
            period: u32::try_from(period).unwrap_or(0),
            counter: u64::try_from(counter).unwrap_or(0),
        };
        if params.period == 0 {
            params.period = 30;
        }
        otp::validate_params(&mut params).map_err(|e| unsupported(format!("service {i} ({issuer}): {e}")))?;
        let secret =
            otp::decode_base32(&secret_str).map_err(|e| unsupported(format!("service {i} ({issuer}): secret: {e}")))?;
        out.push(ImportedAccount { issuer, label, secret, params, tags: Vec::new() });
    }
    if out.is_empty() {
        return Err(unsupported("2FAS backup contains no importable services"));
    }
    Ok(out)
}

fn b64(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace() && *c != '=').collect();
    let std: String = cleaned
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    data_encoding::BASE64_NOPAD
        .decode(std.as_bytes())
        .map_err(|e| unsupported(format!("servicesEncrypted: invalid base64: {e}")))
}

fn twofas_key(password: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), salt, TWOFAS_PBKDF2_ITERATIONS, &mut key[..]);
    key
}

/// Decrypt a 2FAS `servicesEncrypted` value.
pub fn decrypt_2fas(enc: &str, password: &str) -> Result<Zeroizing<Vec<u8>>> {
    let parts: Vec<&str> = enc.trim().split(':').collect();
    if parts.len() < 3 {
        return Err(unsupported("servicesEncrypted: expected ciphertext:salt:iv"));
    }
    let data = b64(parts[0])?;
    let salt = b64(parts[1])?;
    let iv = b64(parts[2])?;
    if iv.len() != 12 {
        return Err(unsupported(format!("servicesEncrypted: unsupported IV length {}", iv.len())));
    }
    if data.len() < 16 {
        return Err(unsupported("servicesEncrypted: ciphertext too short"));
    }
    let key = twofas_key(password, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key[..]).expect("32-byte key");
    cipher
        .decrypt(Nonce::from_slice(&iv), data.as_slice())
        .map(Zeroizing::new)
        .map_err(|_| CoreError::ImportWrongPassword)
}

/// Encrypt services JSON exactly like 2FAS does (used for test fixtures).
pub fn encrypt_2fas_for_tests(services_json: &str, password: &str, salt: &[u8], iv: &[u8; 12]) -> String {
    let key = twofas_key(password, salt);
    let cipher = Aes256Gcm::new_from_slice(&key[..]).expect("32-byte key");
    let ct = cipher.encrypt(Nonce::from_slice(iv), services_json.as_bytes()).expect("encrypt");
    let e = data_encoding::BASE64;
    format!("{}:{}:{}", e.encode(&ct), e.encode(salt), e.encode(iv))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &str = r#"{
      "services": [
        {"name": "GitHub", "secret": "JBSWY3DPEHPK3PXP", "updatedAt": 1700000000000,
         "otp": {"label": "GitHub:alice", "account": "alice", "issuer": "GitHub", "digits": 6, "period": 30,
                 "algorithm": "SHA1", "tokenType": "TOTP", "source": "Link"},
         "order": {"position": 0}, "icon": {"selected": "Label"}},
        {"name": "NoOtpBlock", "secret": "MZXW6YTBOI"},
        {"name": "Blank", "secret": "   ", "otp": {"account": "x"}},
        {"name": "NullSecret", "secret": null},
        {"name": "Bank", "secret": "jbsw y3dp ehpk 3pxp", "otp": {"account": "acct", "issuer": null,
         "digits": 8, "period": 60, "algorithm": "SHA512", "tokenType": "HOTP", "counter": 5}},
        {"name": "Steam", "secret": "JBSWY3DPEHPK3PXP", "otp": {"account": "gaben", "tokenType": "STEAM", "digits": 5}},
        {"secret": "JBSWY3DPEHPK3PXP", "otp": {"algorithm": "SHA224"}},
        {"name": "Weird", "secret": "JBSWY3DPEHPK3PXP", "otp": {"algorithm": "MD5", "digits": null}}
      ],
      "groups": [], "updatedAt": 1700000000000, "schemaVersion": 4, "appVersionCode": 5000000,
      "appVersionName": "5.0.0", "appOrigin": "android"
    }"#;

    #[test]
    fn twofas_plain() {
        assert_eq!(detect(PLAIN).unwrap(), ImportFormat::TwoFas);
        let a = parse_import(PLAIN, None).unwrap();
        assert_eq!(a.len(), 6);
        assert_eq!((a[0].issuer.as_str(), a[0].label.as_str()), ("GitHub", "alice"));
        assert_eq!(&a[0].secret[..], b"Hello!\xde\xad\xbe\xef");
        assert_eq!((a[1].issuer.as_str(), a[1].label.as_str()), ("NoOtpBlock", ""));
        assert_eq!(a[1].params, OtpParams::default());
        assert_eq!(a[2].issuer, "Bank");
        assert_eq!(
            a[2].params,
            OtpParams { otp_type: OtpType::Hotp, algorithm: HashAlgorithm::Sha512, digits: 8, period: 60, counter: 5 }
        );
        assert_eq!(a[3].params.otp_type, OtpType::Steam);
        assert_eq!(a[3].params.digits, 5);
        assert_eq!(a[4].issuer, "Unknown");
        assert_eq!(a[4].params.algorithm, HashAlgorithm::Sha224);
        assert_eq!(a[5].params.algorithm, HashAlgorithm::Sha1);
        assert_eq!(a[5].params.digits, 6);
    }

    /// Codes from an imported 2FAS token match the reference algorithm
    /// (padBase32 + Apache Base32 + HMAC truncation, counter = now / period).
    #[test]
    fn twofas_codes_match_reference_semantics() {
        let a = parse_import(PLAIN, None).unwrap();
        // JBSWY3DPEHPK3PXP, SHA1, 6 digits, t=59 -> computed independently with Python.
        assert_eq!(otp::generate(&a[0].params, &a[0].secret, 59, 0), "996554");
    }

    #[test]
    fn twofas_encrypted() {
        let services = r#"[{"name":"Enc","secret":"JBSWY3DPEHPK3PXP","otp":{"account":"bob","issuer":"Enc","digits":6,"period":30,"algorithm":"SHA256","tokenType":"TOTP"}}]"#;
        let salt = [7u8; 256];
        let iv = [9u8; 12];
        let enc = encrypt_2fas_for_tests(services, "hunter2", &salt, &iv);
        let reference = encrypt_2fas_for_tests("tRiRiT", "hunter2", &salt, &[3u8; 12]);
        let file = format!(
            r#"{{"services":[],"groups":[],"updatedAt":1,"schemaVersion":4,"servicesEncrypted":"{enc}","reference":"{reference}"}}"#
        );
        assert_eq!(detect(&file).unwrap(), ImportFormat::TwoFasEncrypted);
        assert_eq!(parse_import(&file, None).unwrap_err(), CoreError::ImportPasswordRequired);
        assert_eq!(parse_import(&file, Some("")).unwrap_err(), CoreError::ImportPasswordRequired);
        assert_eq!(parse_import(&file, Some("wrong")).unwrap_err(), CoreError::ImportWrongPassword);
        let a = parse_import(&file, Some("hunter2")).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].issuer, "Enc");
        assert_eq!(a[0].label, "bob");
        assert_eq!(a[0].params.algorithm, HashAlgorithm::Sha256);
    }

    #[test]
    fn uri_list() {
        let text = "# exported\n\notpauth://totp/A:a?secret=JBSWY3DPEHPK3PXP\r\n  otpauth://hotp/B:b?secret=MZXW6&counter=3  \n";
        assert_eq!(detect(text).unwrap(), ImportFormat::UriList);
        let a = parse_import(text, None).unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!(a[1].params.counter, 3);
        let err = parse_import("otpauth://totp/A:a?secret=JBSWY3DPEHPK3PXP\notpauth://totp/bad", None).unwrap_err();
        assert!(matches!(err, CoreError::ImportUnsupported(ref m) if m.contains("line 2")), "{err:?}");
    }

    #[test]
    fn unsupported_files() {
        for c in ["", "hello world", "{\"foo\": 1}", "[1,2]", "{not json"] {
            assert!(matches!(parse_import(c, None), Err(CoreError::ImportUnsupported(_))), "{c}");
        }
    }
}
