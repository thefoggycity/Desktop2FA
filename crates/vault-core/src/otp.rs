//! RFC 4226 (HOTP), RFC 6238 (TOTP) and Steam Guard code generation, plus a
//! tolerant Base32 decoder.

use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::model::{HashAlgorithm, OtpParams, OtpType};

pub const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";
pub const MIN_DIGITS: u8 = 5;
pub const MAX_DIGITS: u8 = 8;

fn mac_bytes<M: Mac + hmac::digest::KeyInit>(key: &[u8], msg: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac = <M as hmac::digest::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// HMAC(key, msg) with the selected hash.
pub fn hmac(alg: HashAlgorithm, key: &[u8], msg: &[u8]) -> Zeroizing<Vec<u8>> {
    match alg {
        HashAlgorithm::Sha1 => mac_bytes::<Hmac<sha1::Sha1>>(key, msg),
        HashAlgorithm::Sha224 => mac_bytes::<Hmac<sha2::Sha224>>(key, msg),
        HashAlgorithm::Sha256 => mac_bytes::<Hmac<sha2::Sha256>>(key, msg),
        HashAlgorithm::Sha384 => mac_bytes::<Hmac<sha2::Sha384>>(key, msg),
        HashAlgorithm::Sha512 => mac_bytes::<Hmac<sha2::Sha512>>(key, msg),
    }
}

/// RFC 4226 dynamic truncation: 31-bit integer.
pub fn truncate(alg: HashAlgorithm, key: &[u8], counter: u64) -> u32 {
    let h = hmac(alg, key, &counter.to_be_bytes());
    let offset = (h[h.len() - 1] & 0x0f) as usize;
    (u32::from(h[offset] & 0x7f) << 24)
        | (u32::from(h[offset + 1]) << 16)
        | (u32::from(h[offset + 2]) << 8)
        | u32::from(h[offset + 3])
}

/// RFC 4226 HOTP value, zero-padded decimal.
pub fn hotp(alg: HashAlgorithm, key: &[u8], counter: u64, digits: u8) -> String {
    let bin = truncate(alg, key, counter) as u64;
    let modulus = 10u64.pow(u32::from(digits));
    format!("{:0width$}", bin % modulus, width = digits as usize)
}

/// RFC 6238 TOTP counter (T0 = 0).
pub fn totp_counter(now_unix: u64, period: u32) -> u64 {
    now_unix / u64::from(period.max(1))
}

/// RFC 6238 TOTP value.
pub fn totp(alg: HashAlgorithm, key: &[u8], now_unix: u64, period: u32, digits: u8) -> String {
    hotp(alg, key, totp_counter(now_unix, period), digits)
}

/// Steam Guard: 5 characters from the Steam alphabet, TOTP counter.
pub fn steam(alg: HashAlgorithm, key: &[u8], counter: u64) -> String {
    let mut full = truncate(alg, key, counter);
    let mut out = String::with_capacity(5);
    for _ in 0..5 {
        out.push(STEAM_ALPHABET[(full % 26) as usize] as char);
        full /= 26;
    }
    out
}

/// Seconds remaining in the current time step (1..=period).
pub fn remaining_secs(now_unix: u64, period: u32) -> u32 {
    let p = u64::from(period.max(1));
    (p - (now_unix % p)) as u32
}

/// Code for the given parameters. For HOTP `now_unix` is ignored and the
/// stored counter is used; for TOTP/Steam `counter_offset` selects a
/// neighbouring window (0 = current, 1 = next).
pub fn generate(params: &OtpParams, secret: &[u8], now_unix: u64, counter_offset: u64) -> String {
    match params.otp_type {
        OtpType::Hotp => hotp(params.algorithm, secret, params.counter, params.digits),
        OtpType::Totp => {
            let c = totp_counter(now_unix, params.period) + counter_offset;
            hotp(params.algorithm, secret, c, params.digits)
        }
        OtpType::Steam => {
            let c = totp_counter(now_unix, params.period) + counter_offset;
            steam(params.algorithm, secret, c)
        }
    }
}

/// Validate and normalise OTP parameters in place (Steam forces 5/30).
pub fn validate_params(params: &mut OtpParams) -> Result<()> {
    if params.otp_type == OtpType::Steam {
        params.digits = 5;
        if params.period == 0 {
            params.period = 30;
        }
    }
    if !(MIN_DIGITS..=MAX_DIGITS).contains(&params.digits) {
        return Err(CoreError::InvalidInput(format!(
            "digits must be between {MIN_DIGITS} and {MAX_DIGITS}, got {}",
            params.digits
        )));
    }
    if params.otp_type != OtpType::Hotp && !(1..=86_400).contains(&params.period) {
        return Err(CoreError::InvalidInput(format!("invalid period {}", params.period)));
    }
    if params.period == 0 {
        params.period = 30;
    }
    Ok(())
}

/// Tolerant RFC 4648 Base32 decoder: case-insensitive, ignores whitespace and
/// dashes, accepts missing or excess `=` padding. Trailing partial bits are
/// discarded (same behaviour as Apache Commons Base32 used by the reference app).
pub fn decode_base32(input: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len() * 5 / 8 + 1));
    let mut buffer: u64 = 0;
    let mut bits: u32 = 0;
    let mut seen_pad = false;
    let mut n_chars = 0usize;
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '-' {
            continue;
        }
        if ch == '=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return Err(CoreError::InvalidInput("Base32 data after padding".into()));
        }
        let v = match ch.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u8 - b'A',
            c @ '2'..='7' => c as u8 - b'2' + 26,
            other => return Err(CoreError::InvalidInput(format!("invalid Base32 character {other:?}"))),
        };
        n_chars += 1;
        buffer = (buffer << 5) | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if n_chars == 0 || out.is_empty() {
        return Err(CoreError::InvalidInput("empty secret".into()));
    }
    Ok(out)
}

/// Unpadded upper-case Base32 (for otpauth:// export).
pub fn encode_base32(bytes: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(data_encoding::BASE32_NOPAD.encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC4226_KEY: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc4226_appendix_d() {
        let expected_trunc: [u32; 10] = [
            1284755224, 1094287082, 137359152, 1726969429, 1640338314, 868254676, 1918287922, 82162583, 673399871,
            645520489,
        ];
        let expected =
            ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
        for c in 0..10u64 {
            assert_eq!(truncate(HashAlgorithm::Sha1, RFC4226_KEY, c), expected_trunc[c as usize]);
            assert_eq!(hotp(HashAlgorithm::Sha1, RFC4226_KEY, c, 6), expected[c as usize]);
        }
    }

    #[test]
    fn rfc6238_appendix_b() {
        let k1 = b"12345678901234567890".as_slice();
        let k256 = b"12345678901234567890123456789012".as_slice();
        let k512 = b"1234567890123456789012345678901234567890123456789012345678901234".as_slice();
        let table: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for &(t, s1, s256, s512) in table {
            assert_eq!(totp(HashAlgorithm::Sha1, k1, t, 30, 8), s1, "sha1 t={t}");
            assert_eq!(totp(HashAlgorithm::Sha256, k256, t, 30, 8), s256, "sha256 t={t}");
            assert_eq!(totp(HashAlgorithm::Sha512, k512, t, 30, 8), s512, "sha512 t={t}");
        }
    }

    #[test]
    fn sha224_sha384_produce_codes() {
        // No RFC vectors; expected values computed independently with Python's hmac/hashlib.
        let k = b"12345678901234567890";
        assert_eq!(totp(HashAlgorithm::Sha224, k, 59, 30, 8), "45812810");
        assert_eq!(totp(HashAlgorithm::Sha384, k, 59, 30, 8), "46080675");
        let k224 = b"1234567890123456789012345678";
        let k384 = b"123456789012345678901234567890123456789012345678";
        assert_eq!(totp(HashAlgorithm::Sha224, k224, 1111111109, 30, 8), "82019503");
        assert_eq!(totp(HashAlgorithm::Sha384, k384, 1111111109, 30, 8), "93607533");
    }

    #[test]
    fn steam_alphabet_and_length() {
        let code = steam(HashAlgorithm::Sha1, b"12345678901234567890", 1);
        assert_eq!(code.len(), 5);
        assert!(code.bytes().all(|c| STEAM_ALPHABET.contains(&c)));
        // Steam uses the same truncation as HOTP: verify the mapping by hand.
        let mut full = truncate(HashAlgorithm::Sha1, b"12345678901234567890", 1);
        let mut s = String::new();
        for _ in 0..5 {
            s.push(STEAM_ALPHABET[(full % 26) as usize] as char);
            full /= 26;
        }
        assert_eq!(code, s);
    }

    #[test]
    fn base32_tolerance() {
        let canonical = decode_base32("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(&canonical[..], b"Hello!\xde\xad\xbe\xef");
        for v in [
            "jbswy3dpehpk3pxp",
            "JBSW Y3DP EHPK 3PXP",
            "JBSW-Y3DP-EHPK-3PXP",
            "JBSWY3DPEHPK3PXP========",
            " jbswy3dp\tehpk3pxp\n",
        ] {
            assert_eq!(&decode_base32(v).unwrap()[..], &canonical[..], "{v}");
        }
        // missing padding: "MZXW6" == "foo"
        assert_eq!(&decode_base32("MZXW6").unwrap()[..], b"foo");
        assert_eq!(&decode_base32("MZXW6===").unwrap()[..], b"foo");
        assert!(decode_base32("").is_err());
        assert!(decode_base32("ABC1").is_err());
        assert!(decode_base32("MZ=XW").is_err());
    }

    #[test]
    fn remaining() {
        assert_eq!(remaining_secs(0, 30), 30);
        assert_eq!(remaining_secs(29, 30), 1);
        assert_eq!(remaining_secs(30, 30), 30);
    }
}
