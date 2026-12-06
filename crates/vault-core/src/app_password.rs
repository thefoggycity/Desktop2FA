//! App password: an optional gate in front of a keystore-backed vault
//! (`UnlockMode::KeystoreAppPassword`). It is *not* encryption: the VMK still
//! comes from the OS keystore. What is stored is an Argon2id hash with its own
//! random salt, and it lives only inside the encrypted payload, so someone who
//! has just the vault file cannot run an offline guessing attack on it.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{self, KdfParams};
use crate::error::{CoreError, Result};

/// Argon2id parameters for new app-password hashes: 19 MiB, t = 2, p = 1
/// (the OWASP password-storage baseline). Lighter than the vault KDF
/// (64 MiB, t = 3) because the hash is only reachable after decrypting the
/// payload; still a real password hash.
pub const APP_PASSWORD_KDF: KdfParams = KdfParams { m_kib: 19 * 1024, t_cost: 2, p_cost: 1 };
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;

/// Stored form of the app password (inside `VaultPayload`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AppPasswordHash {
    #[serde(with = "serde_bytes")]
    pub salt: Vec<u8>,
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    #[serde(with = "serde_bytes")]
    pub hash: Vec<u8>,
}

impl std::fmt::Debug for AppPasswordHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppPasswordHash")
            .field("m_kib", &self.m_kib)
            .field("t_cost", &self.t_cost)
            .field("p_cost", &self.p_cost)
            .finish_non_exhaustive()
    }
}

impl AppPasswordHash {
    fn params(&self) -> KdfParams {
        KdfParams { m_kib: self.m_kib, t_cost: self.t_cost, p_cost: self.p_cost }
    }

    /// Hash `password` with a fresh random salt. Slow (Argon2id).
    pub fn create(password: &str, params: KdfParams) -> Result<Self> {
        if password.is_empty() {
            return Err(CoreError::InvalidInput("app password must not be empty".into()));
        }
        let salt: [u8; SALT_LEN] = crypto::random_array();
        let hash = crypto::argon2id(password.as_bytes(), &salt, params)?;
        Ok(Self {
            salt: salt.to_vec(),
            m_kib: params.m_kib,
            t_cost: params.t_cost,
            p_cost: params.p_cost,
            hash: hash.to_vec(),
        })
    }

    /// Constant-time check. Wrong password (or a malformed record) =>
    /// `WrongAppPassword`. Slow (Argon2id).
    pub fn verify(&self, password: &str) -> Result<()> {
        if self.hash.len() != HASH_LEN || self.salt.len() < 8 {
            return Err(CoreError::WrongAppPassword);
        }
        let got = crypto::argon2id(password.as_bytes(), &self.salt, self.params())?;
        if crypto::ct_eq(&got[..], &self.hash) {
            Ok(())
        } else {
            Err(CoreError::WrongAppPassword)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams { m_kib: 64, t_cost: 1, p_cost: 1 };

    #[test]
    fn create_verify_and_salt_is_random() {
        let a = AppPasswordHash::create("1234", FAST).unwrap();
        let b = AppPasswordHash::create("1234", FAST).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.hash, b.hash);
        a.verify("1234").unwrap();
        assert_eq!(a.verify("1235").unwrap_err(), CoreError::WrongAppPassword);
        assert_eq!(a.verify("").unwrap_err(), CoreError::WrongAppPassword);
        assert!(AppPasswordHash::create("", FAST).is_err());
        let mut bad = a.clone();
        bad.hash.truncate(5);
        assert_eq!(bad.verify("1234").unwrap_err(), CoreError::WrongAppPassword);
        assert!(!format!("{a:?}").contains("hash:"), "debug output redacts the hash");
    }

    #[test]
    fn default_params_are_a_real_password_hash() {
        APP_PASSWORD_KDF.validate().unwrap();
        const { assert!(APP_PASSWORD_KDF.m_kib >= 19 * 1024 && APP_PASSWORD_KDF.t_cost >= 2) };
    }
}
