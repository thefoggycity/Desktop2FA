//! Vault data model (encrypted payload contents).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum OtpType {
    #[default]
    Totp,
    Hotp,
    Steam,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum HashAlgorithm {
    #[default]
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlgorithm {
    /// Lenient parse: "SHA1", "sha-256", "HmacSHA512", ...
    pub fn parse(s: &str) -> Option<Self> {
        let norm: String = s.trim().to_ascii_uppercase().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        let norm = norm.strip_prefix("HMAC").unwrap_or(&norm);
        match norm {
            "SHA1" => Some(Self::Sha1),
            "SHA224" => Some(Self::Sha224),
            "SHA256" => Some(Self::Sha256),
            "SHA384" => Some(Self::Sha384),
            "SHA512" => Some(Self::Sha512),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha224 => "SHA224",
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
        }
    }
}

/// OTP generation parameters (everything except the secret).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpParams {
    pub otp_type: OtpType,
    pub algorithm: HashAlgorithm,
    pub digits: u8,
    pub period: u32,
    pub counter: u64,
}

impl Default for OtpParams {
    fn default() -> Self {
        Self { otp_type: OtpType::Totp, algorithm: HashAlgorithm::Sha1, digits: 6, period: 30, counter: 0 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultSettings {
    /// Lock after this many idle seconds (0 = never).
    pub auto_lock_secs: u32,
    /// Clear the clipboard this many seconds after copying a code (0 = never).
    pub clipboard_clear_secs: u32,
    /// Lock when the machine sleeps / screen locks.
    pub lock_on_sleep: bool,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self { auto_lock_secs: 300, clipboard_clear_secs: 30, lock_on_sleep: true }
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultPayload {
    /// 1, or 2 when `app_password` is present (see [`VaultPayload::required_schema_version`]).
    pub schema_version: u32,
    #[zeroize(skip)]
    pub created_at: u64,
    #[zeroize(skip)]
    pub updated_at: u64,
    #[zeroize(skip)]
    #[serde(default)]
    pub settings: VaultSettings,
    pub accounts: Vec<AccountRecord>,
    /// Hash of the app password (only in `UnlockMode::KeystoreAppPassword`).
    /// Absent in payloads written before app passwords existed (schema 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_password: Option<crate::AppPasswordHash>,
}

impl std::fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultPayload")
            .field("schema_version", &self.schema_version)
            .field("settings", &self.settings)
            .field("accounts", &self.accounts)
            .field("app_password", &self.app_password.is_some())
            .finish_non_exhaustive()
    }
}

impl VaultPayload {
    /// Schema of payloads without an app password (unchanged since format v1,
    /// so builds from before app passwords keep opening them).
    pub const SCHEMA_VERSION: u32 = 1;
    /// Schema of payloads carrying `app_password`. Older builds refuse it (and
    /// the header flag that goes with it) instead of silently dropping the field.
    pub const SCHEMA_VERSION_APP_PASSWORD: u32 = 2;

    /// The schema a writer must record for this payload.
    pub fn required_schema_version(&self) -> u32 {
        if self.app_password.is_some() {
            Self::SCHEMA_VERSION_APP_PASSWORD
        } else {
            Self::SCHEMA_VERSION
        }
    }

    pub fn new(now: u64) -> Self {
        Self {
            schema_version: Self::SCHEMA_VERSION,
            created_at: now,
            updated_at: now,
            settings: VaultSettings::default(),
            accounts: Vec::new(),
            app_password: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AccountRecord {
    /// UUIDv4.
    #[zeroize(skip)]
    pub id: [u8; 16],
    pub issuer: String,
    pub label: String,
    /// Raw decoded secret bytes (never the Base32 string).
    #[serde(with = "serde_bytes")]
    pub secret: Vec<u8>,
    #[zeroize(skip)]
    pub otp_type: OtpType,
    #[zeroize(skip)]
    pub algorithm: HashAlgorithm,
    #[zeroize(skip)]
    pub digits: u8,
    #[zeroize(skip)]
    pub period: u32,
    #[zeroize(skip)]
    pub counter: u64,
    #[zeroize(skip)]
    pub pinned: bool,
    #[zeroize(skip)]
    pub sort_order: i32,
    #[zeroize(skip)]
    pub tags: Vec<String>,
    #[zeroize(skip)]
    pub created_at: u64,
    #[zeroize(skip)]
    pub updated_at: u64,
}

impl std::fmt::Debug for AccountRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountRecord")
            .field("id", &format_uuid(&self.id))
            .field("issuer", &self.issuer)
            .field("label", &self.label)
            .field("secret", &"<redacted>")
            .field("otp_type", &self.otp_type)
            .finish_non_exhaustive()
    }
}

impl AccountRecord {
    pub fn params(&self) -> OtpParams {
        OtpParams {
            otp_type: self.otp_type,
            algorithm: self.algorithm,
            digits: self.digits,
            period: self.period,
            counter: self.counter,
        }
    }

    pub fn meta(&self) -> AccountMeta {
        AccountMeta {
            id: self.id,
            issuer: self.issuer.clone(),
            label: self.label.clone(),
            otp_type: self.otp_type,
            algorithm: self.algorithm,
            digits: self.digits,
            period: self.period,
            counter: self.counter,
            pinned: self.pinned,
            sort_order: self.sort_order,
            tags: self.tags.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    /// Case-insensitive match over issuer, label and tags.
    pub fn matches(&self, query_lower: &str) -> bool {
        if query_lower.is_empty() {
            return true;
        }
        self.issuer.to_lowercase().contains(query_lower)
            || self.label.to_lowercase().contains(query_lower)
            || self.tags.iter().any(|t| t.to_lowercase().contains(query_lower))
    }
}

/// Non-secret view of an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountMeta {
    pub id: [u8; 16],
    pub issuer: String,
    pub label: String,
    pub otp_type: OtpType,
    pub algorithm: HashAlgorithm,
    pub digits: u8,
    pub period: u32,
    pub counter: u64,
    pub pinned: bool,
    pub sort_order: i32,
    pub tags: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// A parsed-but-not-yet-stored account (from otpauth URIs, imports, manual entry).
#[derive(Clone)]
pub struct ImportedAccount {
    pub issuer: String,
    pub label: String,
    pub secret: Zeroizing<Vec<u8>>,
    pub params: OtpParams,
    pub tags: Vec<String>,
}

impl std::fmt::Debug for ImportedAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedAccount")
            .field("issuer", &self.issuer)
            .field("label", &self.label)
            .field("secret", &"<redacted>")
            .field("params", &self.params)
            .finish()
    }
}

/// Canonical hyphenated lower-case UUID string.
pub fn format_uuid(id: &[u8; 16]) -> String {
    let h = data_encoding::HEXLOWER.encode(id);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Parse a UUID string (hyphens optional, case-insensitive).
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect::<String>().to_ascii_lowercase();
    if hex.len() != 32 {
        return None;
    }
    let bytes = data_encoding::HEXLOWER.decode(hex.as_bytes()).ok()?;
    bytes.try_into().ok()
}

/// Random UUIDv4.
pub fn new_uuid_v4() -> [u8; 16] {
    let mut b: [u8; 16] = crate::crypto::random_array();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}
