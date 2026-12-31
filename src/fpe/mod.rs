//! Post-Quantum Format-Preserving Encryption (`fpe`): 10-round Balanced Feistel over
//! base-10 digits using a length-prefixed `SHA3-512` (FIPS 202) round PRF with unbiased
//! rejection sampling, plus domain-separated tweak derivation and deterministic keyed
//! tokenization.
//!
//! ## Properties
//! - **Pure-PQ & `no_std + alloc`:** Uses FIPS 202 `SHA3-512` exclusively (zero classical
//!   asymmetric crypto, zero `unsafe` code, WASM-native).
//! - **Exact Format Preservation:** [`encrypt_formatted`] / [`decrypt_formatted`] encrypt
//!   ASCII digits while preserving separator positions (`-`, ` `, `(`, `)`, `+`, `.`) verbatim
//!   (e.g., SSNs, 16-digit PANs, phone numbers).
//! - **Exact Bijection:** `decrypt_digits(key, tweak, &encrypt_digits(key, tweak, d)) == d`
//!   for all decimal digit sequences of length `>= 2`.
//! - **Unbiased Round Digits:** Rejection sampling (`byte < 250`) eliminates modulo-10 bias.
//! - **Tenant & Column Isolation:** [`derive_domain_tweak`] binds domain, tenant/scope, and
//!   field name injectively with 64-bit length prefixes.
//! - **Deterministic Equijoins:** Same `(key, tweak, plaintext)` produces identical output so
//!   downstream SQL/analytics engines can `JOIN` encrypted columns without decrypting.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use sha3::{Digest, Sha3_512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::PrivacyError;

/// Exact NIST SP 800-38G (Rev. 1 aligned, zero floating-point) `FF1-AES256` cipher.
pub mod ff1;
pub use ff1::{
    Ff1Aes256, FF1_MAX_RADIX, FF1_MIN_DOMAIN_SIZE, FF1_MIN_RADIX, FF1_REV1_MIN_DOMAIN_SIZE,
};

/// Number of balanced Feistel rounds (matches NIST SP 800-38G FF1 round count).
pub const FPE_FEISTEL_ROUNDS: u8 = 10;

/// Domain-separation label for the `SHA3-512` Feistel round PRF.
pub const FPE_ROUND_PRF_DOMAIN_V1: &[u8] = b"0x307:pqc-privacy:fpe-feistel-prf:v1";

/// Domain-separation label for deterministic keyed tokenization.
pub const FPE_TOKEN_DOMAIN_V1: &[u8] = b"0x307:pqc-privacy:fpe-token:v1";

/// 256-bit Format-Preserving Encryption key, zeroized on drop and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FpeKey([u8; 32]);

impl FpeKey {
    /// Wrap a 32-byte key.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte key material.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for FpeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FpeKey([REDACTED 32 bytes])")
    }
}

fn domain_sha3_512(domain: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha3_512::new();
    h.update(domain);
    h.update([0u8]);
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let digest = h.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&digest);
    out
}

/// Derive a canonical 32-byte domain-separated FPE tweak from `(domain, scope, field)`.
pub fn derive_domain_tweak(domain: &[u8], scope: &[u8], field: &[u8]) -> [u8; 32] {
    let raw = domain_sha3_512(domain, &[scope, field]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw[..32]);
    out
}

fn feistel_round_prf(
    key: &[u8; 32],
    tweak: &[u8],
    round: u8,
    right: &[u8],
    out_len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    let mut ctr = 0u32;
    while out.len() < out_len {
        let blk = domain_sha3_512(
            FPE_ROUND_PRF_DOMAIN_V1,
            &[key, tweak, &[round], &ctr.to_le_bytes(), right],
        );
        for &byte in blk.iter() {
            if out.len() == out_len {
                break;
            }
            // Rejection sampling eliminates modulo-10 bias (250 is a multiple of 10).
            if byte < 250 {
                out.push(byte % 10);
            }
        }
        ctr = ctr.wrapping_add(1);
    }
    out
}

/// Checked 10-round Balanced Feistel encryption over base-10 digits (`0..=9`).
///
/// Fails closed with [`PrivacyError::EncodingError`] if any input byte is `>= 10`.
pub fn try_encrypt_digits(
    key: &[u8; 32],
    tweak: &[u8],
    digits: &[u8],
) -> Result<Vec<u8>, PrivacyError> {
    if let Some(&bad) = digits.iter().find(|&&d| d >= 10) {
        return Err(PrivacyError::EncodingError(alloc::format!(
            "FPE decimal digit out of range 0..=9: {bad}"
        )));
    }
    Ok(encrypt_digits(key, tweak, digits))
}

/// Checked inverse of [`try_encrypt_digits`].
///
/// Fails closed with [`PrivacyError::EncodingError`] if any input byte is `>= 10`.
pub fn try_decrypt_digits(
    key: &[u8; 32],
    tweak: &[u8],
    digits: &[u8],
) -> Result<Vec<u8>, PrivacyError> {
    if let Some(&bad) = digits.iter().find(|&&d| d >= 10) {
        return Err(PrivacyError::EncodingError(alloc::format!(
            "FPE decimal digit out of range 0..=9: {bad}"
        )));
    }
    Ok(decrypt_digits(key, tweak, digits))
}

/// 10-round Balanced Feistel Format-Preserving Encryption over base-10 digits (`0..=9`).
///
/// Reversibility guarantee: `decrypt_digits(key, tweak, &encrypt_digits(key, tweak, d)) == d`
/// for all decimal slices with `d.len() >= 2`.
pub fn encrypt_digits(key: &[u8; 32], tweak: &[u8], digits: &[u8]) -> Vec<u8> {
    if digits.len() < 2 {
        return digits.to_vec();
    }
    let u = digits.len() / 2;
    let v = digits.len() - u;
    let mut a = digits[..u].to_vec();
    let mut b = digits[u..].to_vec();

    for round in 0..FPE_FEISTEL_ROUNDS {
        let m = if round % 2 == 0 { u } else { v };
        let prf = feistel_round_prf(key, tweak, round, &b, m);
        let mut c = vec![0u8; m];
        for i in 0..m {
            c[i] = (a[i] + prf[i]) % 10;
        }
        a = b;
        b = c;
    }

    let mut out = Vec::with_capacity(digits.len());
    out.extend_from_slice(&a);
    out.extend_from_slice(&b);
    out
}

/// Exact inverse of [`encrypt_digits`].
pub fn decrypt_digits(key: &[u8; 32], tweak: &[u8], digits: &[u8]) -> Vec<u8> {
    if digits.len() < 2 {
        return digits.to_vec();
    }
    let u = digits.len() / 2;
    let v = digits.len() - u;
    let mut a = digits[..u].to_vec();
    let mut b = digits[u..].to_vec();

    for round in (0..FPE_FEISTEL_ROUNDS).rev() {
        let m = if round % 2 == 0 { u } else { v };
        let c = b;
        b = a;
        let prf = feistel_round_prf(key, tweak, round, &b, m);
        let mut prev_a = vec![0u8; m];
        for i in 0..m {
            prev_a[i] = (c[i] + 10 - (prf[i] % 10)) % 10;
        }
        a = prev_a;
    }

    let mut out = Vec::with_capacity(digits.len());
    out.extend_from_slice(&a);
    out.extend_from_slice(&b);
    out
}

/// Format-preserving encryption for formatted numeric strings (e.g. `123-45-6789` → `847-19-3024`),
/// preserving all non-digit separator positions verbatim.
pub fn encrypt_formatted(key: &[u8; 32], tweak: &[u8], input: &str) -> String {
    let digits: Vec<u8> = input
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();
    if digits.len() < 2 {
        return input.to_string();
    }
    let enc = encrypt_digits(key, tweak, &digits);
    let mut idx = 0usize;
    input
        .chars()
        .map(|ch| {
            if ch.is_ascii_digit() {
                let d = (b'0' + enc[idx]) as char;
                idx += 1;
                d
            } else {
                ch
            }
        })
        .collect()
}

/// Exact inverse of [`encrypt_formatted`].
pub fn decrypt_formatted(key: &[u8; 32], tweak: &[u8], input: &str) -> String {
    let digits: Vec<u8> = input
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();
    if digits.len() < 2 {
        return input.to_string();
    }
    let dec = decrypt_digits(key, tweak, &digits);
    let mut idx = 0usize;
    input
        .chars()
        .map(|ch| {
            if ch.is_ascii_digit() {
                let d = (b'0' + dec[idx]) as char;
                idx += 1;
                d
            } else {
                ch
            }
        })
        .collect()
}

/// Compute a deterministic keyed lowercase-hex token (`byte_len` bytes, clamped to `1..=64`)
/// over `(key, tweak, value)` via length-prefixed `SHA3-512` (preserves SQL equijoins).
pub fn deterministic_token_hex(
    key: &[u8; 32],
    tweak: &[u8],
    value: &[u8],
    byte_len: usize,
) -> String {
    let n = byte_len.clamp(1, 64);
    let raw = domain_sha3_512(FPE_TOKEN_DOMAIN_V1, &[key, tweak, value]);
    hex::encode(&raw[..n])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fpe_digits_bijection_across_odd_and_even_lengths() {
        let key = FpeKey::from_bytes([0x5Au8; 32]);
        assert_eq!(alloc::format!("{key:?}"), "FpeKey([REDACTED 32 bytes])");
        let tweak = derive_domain_tweak(b"test/fpe/v1", b"tenant-a", b"ssn");

        for len in 2..=20 {
            let digits: Vec<u8> = (0..len).map(|i| (i % 10) as u8).collect();
            let ct = try_encrypt_digits(key.as_bytes(), &tweak, &digits).unwrap();
            assert_eq!(ct.len(), digits.len());
            assert!(ct.iter().all(|&d| d < 10));
            let pt = try_decrypt_digits(key.as_bytes(), &tweak, &ct).unwrap();
            assert_eq!(pt, digits);
        }
    }

    #[test]
    fn fpe_formatted_preserves_separators_and_isolates_tweaks_and_keys() {
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let t1 = derive_domain_tweak(b"therq.io/ff1/v1", b"did:aethel:tenant-1", b"ssn");
        let t2 = derive_domain_tweak(b"therq.io/ff1/v1", b"did:aethel:tenant-2", b"ssn");

        let ssn = "123-45-6789";
        let enc1 = encrypt_formatted(&k1, &t1, ssn);
        assert_ne!(enc1, ssn);
        assert_eq!(&enc1[3..4], "-");
        assert_eq!(&enc1[6..7], "-");
        assert_eq!(enc1.len(), ssn.len());
        // Deterministic & exact inverse
        assert_eq!(encrypt_formatted(&k1, &t1, ssn), enc1);
        assert_eq!(decrypt_formatted(&k1, &t1, &enc1), ssn);

        // Different tweak or key produces distinct ciphertext
        assert_ne!(encrypt_formatted(&k1, &t2, ssn), enc1);
        assert_ne!(encrypt_formatted(&k2, &t1, ssn), enc1);
        assert_ne!(decrypt_formatted(&k2, &t1, &enc1), ssn);

        // Rejects non-decimal digits fail-closed
        assert!(try_encrypt_digits(&k1, &t1, &[1, 10, 3]).is_err());
        assert!(try_decrypt_digits(&k1, &t1, &[1, 255]).is_err());

        // Deterministic tokenization
        let tok1 = deterministic_token_hex(&k1, &t1, b"alice@example.com", 8);
        let tok2 = deterministic_token_hex(&k1, &t1, b"alice@example.com", 8);
        let tok3 = deterministic_token_hex(&k1, &t2, b"alice@example.com", 8);
        assert_eq!(tok1.len(), 16);
        assert_eq!(tok1, tok2);
        assert_ne!(tok1, tok3);
    }
}
