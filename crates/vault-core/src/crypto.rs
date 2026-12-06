//! Cryptographic primitives: XChaCha20-Poly1305, HKDF-SHA256, Argon2id, CSPRNG.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

pub const KEY_LEN: usize = 32;
pub const XNONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// 256-bit key wrapped so it is zeroized on drop.
pub type Key32 = Zeroizing<[u8; KEY_LEN]>;

pub const PAYLOAD_INFO: &[u8] = b"d2fa-v1-payload";

/// Fill an array from the OS CSPRNG. Panics only if the OS RNG is unavailable.
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS CSPRNG unavailable");
    b
}

/// Generate a fresh Vault Master Key.
pub fn generate_vmk() -> Key32 {
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(&mut k[..]).expect("OS CSPRNG unavailable");
    k
}

/// Convert a byte slice (e.g. from the OS keystore) into a key.
pub fn key_from_slice(bytes: &[u8]) -> Result<Key32> {
    if bytes.len() != KEY_LEN {
        return Err(CoreError::CorruptedOrWrongKey);
    }
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    k.copy_from_slice(bytes);
    Ok(k)
}

/// payload_key = HKDF-SHA256(ikm = VMK, salt = vault_id, info = "d2fa-v1-payload")
pub fn derive_payload_key(vmk: &[u8; KEY_LEN], vault_id: &[u8; 16]) -> Key32 {
    let hk = Hkdf::<Sha256>::new(Some(vault_id), vmk);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(PAYLOAD_INFO, &mut out[..]).expect("32 bytes is a valid HKDF length");
    out
}

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Spec values: m = 64 MiB, t = 3, p = 1.
    pub const DEFAULT: KdfParams = KdfParams { m_kib: 65_536, t_cost: 3, p_cost: 1 };

    /// Reject absurd parameters read from untrusted files (DoS guard) and
    /// too-weak ones.
    pub fn validate(&self) -> Result<()> {
        if self.m_kib < 8 * self.p_cost.max(1)
            || self.m_kib > 4 * 1024 * 1024
            || self.t_cost == 0
            || self.t_cost > 100
            || self.p_cost == 0
            || self.p_cost > 64
        {
            return Err(CoreError::Format(format!("unacceptable Argon2 parameters {self:?}")));
        }
        Ok(())
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Argon2id(passphrase, salt) -> 32-byte key.
pub fn argon2id(passphrase: &[u8], salt: &[u8], params: KdfParams) -> Result<Key32> {
    params.validate()?;
    let p = argon2::Params::new(params.m_kib, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| CoreError::Crypto(format!("argon2 params: {e}")))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    a.hash_password_into(passphrase, salt, &mut out[..]).map_err(|e| CoreError::Crypto(format!("argon2: {e}")))?;
    Ok(out)
}

/// XChaCha20-Poly1305 encrypt; returns ciphertext || tag.
pub fn seal(key: &[u8; KEY_LEN], nonce: &[u8; XNONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| CoreError::Crypto("encryption failed".into()))
}

/// XChaCha20-Poly1305 decrypt of ciphertext || tag.
pub fn open(key: &[u8; KEY_LEN], nonce: &[u8; XNONCE_LEN], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| CoreError::CorruptedOrWrongKey)
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_aad_binding() {
        let k = generate_vmk();
        let n: [u8; 24] = random_array();
        let ct = seal(&k, &n, b"aad", b"hello").unwrap();
        assert_eq!(ct.len(), 5 + TAG_LEN);
        assert_eq!(&open(&k, &n, b"aad", &ct).unwrap()[..], b"hello");
        assert_eq!(open(&k, &n, b"aaD", &ct).unwrap_err(), CoreError::CorruptedOrWrongKey);
    }

    #[test]
    fn hkdf_depends_on_vault_id() {
        let k = generate_vmk();
        let a = derive_payload_key(&k, &[1; 16]);
        let b = derive_payload_key(&k, &[2; 16]);
        assert_ne!(*a, *b);
    }

    #[test]
    fn argon2_rejects_silly_params() {
        assert!(argon2id(b"x", &[0; 32], KdfParams { m_kib: u32::MAX, t_cost: 1, p_cost: 1 }).is_err());
        let a = argon2id(b"x", &[0; 32], KdfParams { m_kib: 64, t_cost: 1, p_cost: 1 }).unwrap();
        let b = argon2id(b"y", &[0; 32], KdfParams { m_kib: 64, t_cost: 1, p_cost: 1 }).unwrap();
        assert_ne!(*a, *b);
    }
}
