//! `otpauth://` and Google Authenticator `otpauth-migration://` parsing and
//! `otpauth://` generation.

use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::model::{AccountRecord, HashAlgorithm, ImportedAccount, OtpParams, OtpType};
use crate::otp;

fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidUri(msg.into())
}

fn decode_component(s: &str, plus_is_space: bool) -> Result<String> {
    let owned;
    let s = if plus_is_space {
        owned = s.replace('+', " ");
        owned.as_str()
    } else {
        s
    };
    percent_decode_str(s)
        .decode_utf8()
        .map(|c| c.into_owned())
        .map_err(|_| invalid("invalid UTF-8 in percent-encoding"))
}

/// Split `"Issuer:account"` (also tolerates `"Issuer: account"`).
fn split_label(label: &str) -> (Option<String>, String) {
    match label.split_once(':') {
        Some((i, a)) => (Some(i.trim().to_string()), a.trim().to_string()),
        None => (None, label.trim().to_string()),
    }
}

/// Parse any supported URI (otpauth or otpauth-migration).
pub fn parse_any(uri: &str) -> Result<Vec<ImportedAccount>> {
    let t = uri.trim();
    let lower = t.get(..22).unwrap_or(t).to_ascii_lowercase();
    if lower.starts_with("otpauth-migration://") {
        parse_migration(t)
    } else if lower.starts_with("otpauth://") {
        Ok(vec![parse_otpauth(t)?])
    } else {
        Err(invalid("not an otpauth:// or otpauth-migration:// URI"))
    }
}

/// Parse a single `otpauth://TYPE/LABEL?PARAMS` URI.
pub fn parse_otpauth(uri: &str) -> Result<ImportedAccount> {
    let uri = uri.trim();
    let rest = uri
        .get(..10)
        .filter(|p| p.eq_ignore_ascii_case("otpauth://"))
        .map(|_| &uri[10..])
        .ok_or_else(|| invalid("missing otpauth:// scheme"))?;
    let (before_query, query) = match rest.split_once('?') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let query = query.split('#').next().unwrap_or("");
    let (type_str, raw_label) = match before_query.split_once('/') {
        Some((t, l)) => (t, l),
        None => (before_query, ""),
    };
    let mut otp_type = match type_str.to_ascii_lowercase().as_str() {
        "totp" => OtpType::Totp,
        "hotp" => OtpType::Hotp,
        "steam" => OtpType::Steam,
        other => return Err(invalid(format!("unsupported OTP type {other:?}"))),
    };
    let label = decode_component(raw_label, false)?;
    let (label_issuer, account) = split_label(&label);

    let mut secret: Option<Zeroizing<String>> = None;
    let mut issuer_param: Option<String> = None;
    let mut algorithm = HashAlgorithm::Sha1;
    let mut digits: Option<u8> = None;
    let mut period: u32 = 30;
    let mut counter: Option<u64> = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = k.to_ascii_lowercase();
        match key.as_str() {
            "secret" => secret = Some(Zeroizing::new(decode_component(v, false)?)),
            "issuer" => issuer_param = Some(decode_component(v, true)?.trim().to_string()),
            "algorithm" => {
                let a = decode_component(v, true)?;
                algorithm = HashAlgorithm::parse(&a).ok_or_else(|| invalid(format!("unsupported algorithm {a:?}")))?;
            }
            "digits" => {
                digits = Some(decode_component(v, true)?.trim().parse().map_err(|_| invalid("digits is not a number"))?)
            }
            "period" => {
                period = decode_component(v, true)?.trim().parse().map_err(|_| invalid("period is not a number"))?
            }
            "counter" => {
                counter =
                    Some(decode_component(v, true)?.trim().parse().map_err(|_| invalid("counter is not a number"))?)
            }
            "encoder" if decode_component(v, true)?.eq_ignore_ascii_case("steam") => otp_type = OtpType::Steam,
            _ => {} // image, color, etc.: ignored
        }
    }
    let secret = secret.ok_or_else(|| invalid("missing secret parameter"))?;
    let secret_bytes = otp::decode_base32(&secret).map_err(|e| invalid(format!("secret: {e}")))?;
    if otp_type == OtpType::Hotp && counter.is_none() {
        // RFC/Google spec says counter is required for HOTP; be lenient.
        counter = Some(0);
    }
    let issuer = issuer_param.filter(|s| !s.is_empty()).or(label_issuer).unwrap_or_default();
    let mut params = OtpParams {
        otp_type,
        algorithm,
        digits: digits.unwrap_or(if otp_type == OtpType::Steam { 5 } else { 6 }),
        period,
        counter: counter.unwrap_or(0),
    };
    otp::validate_params(&mut params).map_err(|e| invalid(e.to_string()))?;
    Ok(ImportedAccount { issuer, label: account, secret: secret_bytes, params, tags: Vec::new() })
}

/// Characters escaped in the otpauth label/query (everything but unreserved).
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~').remove(b'@');

/// Build an `otpauth://` URI for an account (contains the raw secret!).
pub fn to_otpauth(rec: &AccountRecord) -> Zeroizing<String> {
    let typ = match rec.otp_type {
        OtpType::Totp => "totp",
        OtpType::Hotp => "hotp",
        OtpType::Steam => "steam",
    };
    let enc = |s: &str| utf8_percent_encode(s, COMPONENT).to_string();
    let label =
        if rec.issuer.is_empty() { enc(&rec.label) } else { format!("{}:{}", enc(&rec.issuer), enc(&rec.label)) };
    let secret = otp::encode_base32(&rec.secret);
    let mut s = Zeroizing::new(String::with_capacity(128 + secret.len()));
    s.push_str("otpauth://");
    s.push_str(typ);
    s.push('/');
    s.push_str(&label);
    s.push_str("?secret=");
    s.push_str(&secret);
    if !rec.issuer.is_empty() {
        s.push_str("&issuer=");
        s.push_str(&enc(&rec.issuer));
    }
    s.push_str("&algorithm=");
    s.push_str(rec.algorithm.as_str());
    s.push_str(&format!("&digits={}", rec.digits));
    match rec.otp_type {
        OtpType::Hotp => s.push_str(&format!("&counter={}", rec.counter)),
        _ => s.push_str(&format!("&period={}", rec.period)),
    }
    s
}

// ---------------------------------------------------------------------------
// Google Authenticator migration (protobuf), hand-written prost messages.
// ---------------------------------------------------------------------------

pub mod migration_pb {
    //! `MigrationPayload` from Google Authenticator export QR codes.
    //! Enum fields are kept as raw `i32` (wire-compatible with proto3 enums).

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct OtpParameters {
        #[prost(bytes = "vec", tag = "1")]
        pub secret: Vec<u8>,
        #[prost(string, tag = "2")]
        pub name: String,
        #[prost(string, tag = "3")]
        pub issuer: String,
        /// 0 unspecified, 1 SHA1, 2 SHA256, 3 SHA512, 4 MD5
        #[prost(int32, tag = "4")]
        pub algorithm: i32,
        /// 0 unspecified, 1 SIX, 2 EIGHT
        #[prost(int32, tag = "5")]
        pub digits: i32,
        /// 0 unspecified, 1 HOTP, 2 TOTP
        #[prost(int32, tag = "6")]
        pub r#type: i32,
        #[prost(int64, tag = "7")]
        pub counter: i64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct MigrationPayload {
        #[prost(message, repeated, tag = "1")]
        pub otp_parameters: Vec<OtpParameters>,
        #[prost(int32, tag = "2")]
        pub version: i32,
        #[prost(int32, tag = "3")]
        pub batch_size: i32,
        #[prost(int32, tag = "4")]
        pub batch_index: i32,
        #[prost(int32, tag = "5")]
        pub batch_id: i32,
    }
}

fn decode_base64_lenient(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace() && *c != '=').collect();
    // Accept both standard and URL-safe alphabets.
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
        .map(Zeroizing::new)
        .map_err(|e| invalid(format!("invalid base64 data: {e}")))
}

/// Parse `otpauth-migration://offline?data=<base64 protobuf>`.
pub fn parse_migration(uri: &str) -> Result<Vec<ImportedAccount>> {
    use prost::Message;
    let uri = uri.trim();
    let (_, query) = uri.split_once('?').ok_or_else(|| invalid("missing query"))?;
    let data =
        query.split('&').find_map(|p| p.strip_prefix("data=")).ok_or_else(|| invalid("missing data parameter"))?;
    // '+' in base64 must not become a space: decode percent-escapes only.
    let data = Zeroizing::new(decode_component(data, false)?);
    let raw = decode_base64_lenient(&data)?;
    let payload = migration_pb::MigrationPayload::decode(&raw[..])
        .map_err(|e| invalid(format!("invalid migration payload: {e}")))?;
    let mut out = Vec::with_capacity(payload.otp_parameters.len());
    for (i, mut p) in payload.otp_parameters.into_iter().enumerate() {
        let secret = Zeroizing::new(std::mem::take(&mut p.secret));
        if secret.is_empty() {
            return Err(invalid(format!("entry {i}: empty secret")));
        }
        let algorithm = match p.algorithm {
            0 | 1 => HashAlgorithm::Sha1,
            2 => HashAlgorithm::Sha256,
            3 => HashAlgorithm::Sha512,
            4 => return Err(invalid(format!("entry {i}: MD5 is not supported"))),
            n => return Err(invalid(format!("entry {i}: unknown algorithm {n}"))),
        };
        let digits = match p.digits {
            0 | 1 => 6,
            2 => 8,
            n => return Err(invalid(format!("entry {i}: unknown digit count {n}"))),
        };
        let otp_type = match p.r#type {
            0 | 2 => OtpType::Totp,
            1 => OtpType::Hotp,
            n => return Err(invalid(format!("entry {i}: unknown OTP type {n}"))),
        };
        let (name_issuer, account) = split_label(&p.name);
        let issuer =
            if !p.issuer.trim().is_empty() { p.issuer.trim().to_string() } else { name_issuer.unwrap_or_default() };
        let mut params = OtpParams { otp_type, algorithm, digits, period: 30, counter: p.counter.max(0) as u64 };
        otp::validate_params(&mut params).map_err(|e| invalid(e.to_string()))?;
        out.push(ImportedAccount { issuer, label: account, secret, params, tags: Vec::new() });
    }
    if out.is_empty() {
        return Err(invalid("migration payload contains no accounts"));
    }
    Ok(out)
}

/// Build a migration URI (used for tests and interoperability).
pub fn to_migration_uri(accounts: &[(String, String, Vec<u8>, OtpParams)]) -> String {
    use prost::Message;
    let payload = migration_pb::MigrationPayload {
        otp_parameters: accounts
            .iter()
            .map(|(issuer, label, secret, p)| migration_pb::OtpParameters {
                secret: secret.clone(),
                name: if issuer.is_empty() { label.clone() } else { format!("{issuer}:{label}") },
                issuer: issuer.clone(),
                algorithm: match p.algorithm {
                    HashAlgorithm::Sha256 => 2,
                    HashAlgorithm::Sha512 => 3,
                    _ => 1,
                },
                digits: if p.digits == 8 { 2 } else { 1 },
                r#type: if p.otp_type == OtpType::Hotp { 1 } else { 2 },
                counter: p.counter as i64,
            })
            .collect(),
        version: 1,
        batch_size: 1,
        batch_index: 0,
        batch_id: 42,
    };
    let b64 = data_encoding::BASE64.encode(&payload.encode_to_vec());
    format!("otpauth-migration://offline?data={}", utf8_percent_encode(&b64, NON_ALPHANUMERIC))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_totp() {
        let a =
            parse_otpauth("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example").unwrap();
        assert_eq!(a.issuer, "Example");
        assert_eq!(a.label, "alice@google.com");
        assert_eq!(&a.secret[..], b"Hello!\xde\xad\xbe\xef");
        assert_eq!(a.params, OtpParams::default());
    }

    #[test]
    fn edge_cases() {
        // Missing issuer entirely.
        let a = parse_otpauth("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(a.issuer, "");
        assert_eq!(a.label, "alice");
        // Issuer only from the label prefix, URL-encoded, with space after colon.
        let a = parse_otpauth("otpauth://totp/ACME%20Co:%20john.doe%40email.com?secret=jbswy3dpehpk3pxp").unwrap();
        assert_eq!(a.issuer, "ACME Co");
        assert_eq!(a.label, "john.doe@email.com");
        // Encoded colon in label; issuer param wins over prefix.
        let a = parse_otpauth("otpauth://totp/Old%3Abob?secret=JBSWY3DPEHPK3PXP&issuer=New+Name").unwrap();
        assert_eq!(a.issuer, "New Name");
        assert_eq!(a.label, "bob");
        // Case-insensitive scheme/type, params, padded & unpadded secrets.
        let a = parse_otpauth("OTPAUTH://TOTP/x?SECRET=MZXW6===&Algorithm=sha256&Digits=8&Period=60").unwrap();
        assert_eq!(&a.secret[..], b"foo");
        assert_eq!(a.params.algorithm, HashAlgorithm::Sha256);
        assert_eq!(a.params.digits, 8);
        assert_eq!(a.params.period, 60);
        let a = parse_otpauth("otpauth://totp/x?secret=MZXW6&algorithm=SHA512").unwrap();
        assert_eq!(&a.secret[..], b"foo");
        assert_eq!(a.params.algorithm, HashAlgorithm::Sha512);
        // HOTP with counter.
        let a = parse_otpauth("otpauth://hotp/Svc:me?secret=JBSWY3DPEHPK3PXP&counter=42").unwrap();
        assert_eq!(a.params.otp_type, OtpType::Hotp);
        assert_eq!(a.params.counter, 42);
        // Steam (both spellings).
        let a = parse_otpauth("otpauth://steam/Steam:gaben?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(a.params.otp_type, OtpType::Steam);
        assert_eq!(a.params.digits, 5);
        let a = parse_otpauth("otpauth://totp/Steam:gaben?secret=JBSWY3DPEHPK3PXP&encoder=steam&digits=5").unwrap();
        assert_eq!(a.params.otp_type, OtpType::Steam);
        // Unicode label.
        let a = parse_otpauth("otpauth://totp/%E4%BE%8B%E5%AD%90:%E7%94%A8%E6%88%B7?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(a.issuer, "例子");
        assert_eq!(a.label, "用户");
        // Errors.
        assert!(parse_otpauth("otpauth://totp/x").is_err());
        assert!(parse_otpauth("otpauth://totp/x?secret=").is_err());
        assert!(parse_otpauth("otpauth://xotp/x?secret=JBSWY3DP").is_err());
        assert!(parse_otpauth("otpauth://totp/x?secret=JBSWY3DP&digits=12").is_err());
        assert!(parse_otpauth("otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5").is_err());
        assert!(parse_otpauth("otpauth://totp/x?secret=JBSWY3DP&period=0").is_err());
        assert!(parse_otpauth("https://example.com").is_err());
    }

    #[test]
    fn export_roundtrip() {
        for uri in [
            "otpauth://totp/A%20B:c%2Bd@e?secret=JBSWY3DPEHPK3PXP&issuer=A%20B&digits=8&period=45&algorithm=SHA256",
            "otpauth://hotp/X:y?secret=JBSWY3DPEHPK3PXP&counter=7",
            "otpauth://steam/Steam:me?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/noissuer?secret=JBSWY3DPEHPK3PXP",
        ] {
            let a = parse_otpauth(uri).unwrap();
            let rec = AccountRecord {
                id: [0; 16],
                issuer: a.issuer.clone(),
                label: a.label.clone(),
                secret: a.secret.to_vec(),
                otp_type: a.params.otp_type,
                algorithm: a.params.algorithm,
                digits: a.params.digits,
                period: a.params.period,
                counter: a.params.counter,
                pinned: false,
                sort_order: 0,
                tags: vec![],
                created_at: 0,
                updated_at: 0,
            };
            let out = to_otpauth(&rec);
            let b = parse_otpauth(&out).unwrap();
            assert_eq!(
                (a.issuer, a.label, &a.secret[..], a.params),
                (b.issuer, b.label, &b.secret[..], b.params),
                "{}",
                *out
            );
        }
    }

    #[test]
    fn migration_multi_account() {
        let accts = vec![
            (
                "Google".to_string(),
                "alice@gmail.com".to_string(),
                b"12345678901234567890".to_vec(),
                OtpParams::default(),
            ),
            (
                "GitHub".to_string(),
                "alice".to_string(),
                b"abcdefghij".to_vec(),
                OtpParams { algorithm: HashAlgorithm::Sha256, digits: 8, ..Default::default() },
            ),
            (
                String::new(),
                "Bank:hotp-user".to_string(),
                vec![1, 2, 3, 4, 5],
                OtpParams { otp_type: OtpType::Hotp, counter: 9, ..Default::default() },
            ),
        ];
        let uri = to_migration_uri(&accts);
        let parsed = parse_any(&uri).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].issuer, "Google");
        assert_eq!(parsed[0].label, "alice@gmail.com");
        assert_eq!(&parsed[0].secret[..], b"12345678901234567890");
        assert_eq!(parsed[1].params.algorithm, HashAlgorithm::Sha256);
        assert_eq!(parsed[1].params.digits, 8);
        assert_eq!(parsed[2].issuer, "Bank");
        assert_eq!(parsed[2].label, "hotp-user");
        assert_eq!(parsed[2].params.otp_type, OtpType::Hotp);
        assert_eq!(parsed[2].params.counter, 9);
    }

    /// A real-world-shaped payload encoded independently (Python protobuf-less
    /// hand encoding) to make sure the hand-written prost schema matches the wire.
    #[test]
    fn migration_known_bytes() {
        // otp_parameters { secret: "Hello!\xde\xad\xbe\xef" name: "alice@example.com"
        //   issuer: "Example" algorithm: SHA1 digits: SIX type: TOTP } version: 1
        let mut msg = Vec::new();
        let mut inner = Vec::new();
        inner.extend_from_slice(&[0x0a, 10]);
        inner.extend_from_slice(b"Hello!\xde\xad\xbe\xef");
        inner.extend_from_slice(&[0x12, 17]);
        inner.extend_from_slice(b"alice@example.com");
        inner.extend_from_slice(&[0x1a, 7]);
        inner.extend_from_slice(b"Example");
        inner.extend_from_slice(&[0x20, 1, 0x28, 1, 0x30, 2]);
        msg.push(0x0a);
        msg.push(inner.len() as u8);
        msg.extend_from_slice(&inner);
        msg.extend_from_slice(&[0x10, 1]);
        let b64 = data_encoding::BASE64.encode(&msg);
        // Unescaped '+' and '/' as some QR generators emit them.
        let uri = format!("otpauth-migration://offline?data={b64}");
        let parsed = parse_migration(&uri).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].issuer, "Example");
        assert_eq!(&parsed[0].secret[..], b"Hello!\xde\xad\xbe\xef");
        assert!(parse_migration("otpauth-migration://offline?data=!!!").is_err());
    }
}
