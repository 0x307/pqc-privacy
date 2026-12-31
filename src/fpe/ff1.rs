//! NIST SP 800-38G (Rev. 1 aligned, zero floating-point) **FF1-AES256** Format-Preserving Encryption.
//!
//! Implements NIST SP 800-38G Algorithm 7 (`FF1.Encrypt`) and Algorithm 8 (`FF1.Decrypt`) using:
//! - 256-bit `AES-256` (`CIPH_K` forward cipher only — never inverse AES, matching SP 800-38G Rev. 1)
//! - Exact integer arithmetic for `b = ceil(ceil(v * log2(radix)) / 8)` (zero floating-point math,
//!   preventing Bleichenbacher's Bouncy Castle precision bug per SP 800-38G Rev. 1 2PD)
//! - Arbitrarily wide big-endian unsigned arithmetic (`no_std + alloc`, `#![forbid(unsafe_code)]`)
//! - Radix `2..=36` (decimal digits `0..=9` as well as full alphanumeric `0-9, a-z`)
//! - `ZeroizeOnDrop` key wrapper (`Ff1Aes256`)

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes256, Block};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::PrivacyError;

/// Minimum allowed radix per NIST SP 800-38G.
pub const FF1_MIN_RADIX: u32 = 2;
/// Maximum supported radix in this module (`0-9a-z`).
pub const FF1_MAX_RADIX: u32 = 36;
/// Minimum domain size `radix^n` per NIST SP 800-38G (2016).
pub const FF1_MIN_DOMAIN_SIZE: u128 = 100;
/// Recommended / Rev. 1 minimum domain size `radix^n >= 1,000,000`.
pub const FF1_REV1_MIN_DOMAIN_SIZE: u128 = 1_000_000;

/// NIST SP 800-38G **FF1-AES256** Format-Preserving Encryption key (256-bit quantum-resistant key).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Ff1Aes256 {
    key: [u8; 32],
    radix: u32,
}

impl fmt::Debug for Ff1Aes256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ff1Aes256")
            .field("radix", &self.radix)
            .field("key", &"[REDACTED 32 bytes]")
            .finish()
    }
}

impl Ff1Aes256 {
    /// Construct a new `FF1-AES256` instance for the given `radix` (`2..=36`).
    pub fn new(key: [u8; 32], radix: u32) -> Result<Self, PrivacyError> {
        if !(FF1_MIN_RADIX..=FF1_MAX_RADIX).contains(&radix) {
            return Err(PrivacyError::EncodingError(format!(
                "FF1 radix must be in {FF1_MIN_RADIX}..={FF1_MAX_RADIX}, got {radix}"
            )));
        }
        Ok(Self { key, radix })
    }

    /// Convenience constructor for decimal (`radix = 10`) SSNs, PANs, and phone numbers.
    pub fn decimal(key: [u8; 32]) -> Self {
        Self { key, radix: 10 }
    }

    /// Configured radix (`2..=36`).
    #[inline]
    pub const fn radix(&self) -> u32 {
        self.radix
    }

    /// Validate NIST SP 800-38G length and domain constraints (`n >= 2`, `radix^n >= min_domain`).
    fn validate_input(&self, numerals: &[u8], min_domain: u128) -> Result<(), PrivacyError> {
        let n = numerals.len();
        if n < 2 {
            return Err(PrivacyError::EncodingError(
                "FF1 input length must be >= 2".to_string(),
            ));
        }
        if let Some(&bad) = numerals.iter().find(|&&d| u32::from(d) >= self.radix) {
            return Err(PrivacyError::EncodingError(format!(
                "FF1 numeral {bad} out of range for radix {}",
                self.radix
            )));
        }
        let mut domain: u128 = 1;
        for _ in 0..n {
            domain = domain.saturating_mul(u128::from(self.radix));
            if domain >= min_domain {
                break;
            }
        }
        if domain < min_domain {
            return Err(PrivacyError::EncodingError(format!(
                "FF1 domain size {}^{} = {} is below minimum {}",
                self.radix, n, domain, min_domain
            )));
        }
        Ok(())
    }

    /// Encrypt a numeral string (`0..radix`) using NIST SP 800-38G Algorithm 7 (`FF1.Encrypt`).
    pub fn encrypt_numerals(
        &self,
        tweak: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, PrivacyError> {
        self.validate_input(plaintext, FF1_MIN_DOMAIN_SIZE)?;
        self.ff1_transform(tweak, plaintext, true)
    }

    /// Decrypt a numeral string (`0..radix`) using NIST SP 800-38G Algorithm 8 (`FF1.Decrypt`).
    pub fn decrypt_numerals(
        &self,
        tweak: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, PrivacyError> {
        self.validate_input(ciphertext, FF1_MIN_DOMAIN_SIZE)?;
        self.ff1_transform(tweak, ciphertext, false)
    }

    /// Encrypt enforcing SP 800-38G Rev. 1 minimum domain size (`radix^n >= 1,000,000`).
    pub fn encrypt_numerals_rev1(
        &self,
        tweak: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, PrivacyError> {
        self.validate_input(plaintext, FF1_REV1_MIN_DOMAIN_SIZE)?;
        self.ff1_transform(tweak, plaintext, true)
    }

    /// Decrypt enforcing SP 800-38G Rev. 1 minimum domain size (`radix^n >= 1,000,000`).
    pub fn decrypt_numerals_rev1(
        &self,
        tweak: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, PrivacyError> {
        self.validate_input(ciphertext, FF1_REV1_MIN_DOMAIN_SIZE)?;
        self.ff1_transform(tweak, ciphertext, false)
    }

    /// Encrypt formatted ASCII decimal strings (e.g. `123-45-6789`), preserving all separators.
    pub fn encrypt_formatted_decimal(
        &self,
        tweak: &[u8],
        input: &str,
    ) -> Result<String, PrivacyError> {
        if self.radix != 10 {
            return Err(PrivacyError::EncodingError(
                "encrypt_formatted_decimal requires radix == 10".to_string(),
            ));
        }
        let digits: Vec<u8> = input
            .bytes()
            .filter(|b| b.is_ascii_digit())
            .map(|b| b - b'0')
            .collect();
        let enc = self.encrypt_numerals(tweak, &digits)?;
        let mut idx = 0usize;
        Ok(input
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
            .collect())
    }

    /// Decrypt formatted ASCII decimal strings produced by [`Self::encrypt_formatted_decimal`].
    pub fn decrypt_formatted_decimal(
        &self,
        tweak: &[u8],
        input: &str,
    ) -> Result<String, PrivacyError> {
        if self.radix != 10 {
            return Err(PrivacyError::EncodingError(
                "decrypt_formatted_decimal requires radix == 10".to_string(),
            ));
        }
        let digits: Vec<u8> = input
            .bytes()
            .filter(|b| b.is_ascii_digit())
            .map(|b| b - b'0')
            .collect();
        let dec = self.decrypt_numerals(tweak, &digits)?;
        let mut idx = 0usize;
        Ok(input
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
            .collect())
    }

    fn ff1_transform(
        &self,
        tweak: &[u8],
        input: &[u8],
        encrypt: bool,
    ) -> Result<Vec<u8>, PrivacyError> {
        let n = input.len();
        let t = tweak.len();
        if n > u32::MAX as usize || t > u32::MAX as usize {
            return Err(PrivacyError::EncodingError(
                "FF1 input or tweak length exceeds 2^32 - 1".to_string(),
            ));
        }
        let u = n / 2;
        let v = n - u;

        // Exact integer computation of b = ceil(ceil(v * log2(radix)) / 8):
        // radix^v - 1 has bit-length equal to ceil(v * log2(radix)) whenever radix^v > 1.
        let radix_pow_u = big_pow(self.radix, u);
        let radix_pow_v = if u == v {
            radix_pow_u.clone()
        } else {
            big_mul_u32(&radix_pow_u, self.radix)
        };
        let max_v_val = big_sub_one(&radix_pow_v);
        let v_bits = big_bit_len(&max_v_val);
        let b = v_bits.div_ceil(8);
        let d = 4 * b.div_ceil(4) + 4;

        // Step 5: 16-byte header block P
        let mut p = [0u8; 16];
        p[0] = 1;
        p[1] = 2;
        p[2] = 1;
        p[3] = ((self.radix >> 16) & 0xff) as u8;
        p[4] = ((self.radix >> 8) & 0xff) as u8;
        p[5] = (self.radix & 0xff) as u8;
        p[6] = 10;
        p[7] = (u % 256) as u8;
        p[8..12].copy_from_slice(&(n as u32).to_be_bytes());
        p[12..16].copy_from_slice(&(t as u32).to_be_bytes());

        let pad_len = (16 - ((t + b + 1) % 16)) % 16;
        let cipher = Aes256::new_from_slice(&self.key)
            .map_err(|_| PrivacyError::EncodingError("AES-256 key init failed".to_string()))?;

        let mut a = input[..u].to_vec();
        let mut b_half = input[u..].to_vec();
        let mut q_buf = Vec::with_capacity(t + pad_len + 1 + b);
        let mut s_buf = Vec::with_capacity(d.div_ceil(16) * 16);

        let rounds: [u8; 10] = if encrypt {
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
        } else {
            [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
        };

        for round in rounds {
            let m = if round % 2 == 0 { u } else { v };
            let modulus = if m == u { &radix_pow_u } else { &radix_pow_v };

            let (active_right, active_left) = if encrypt {
                (&b_half, &a)
            } else {
                (&a, &b_half)
            };

            // Q = T || 0^{pad_len} || [round]^1 || [NUM_radix(active_right)]^b
            q_buf.clear();
            q_buf.extend_from_slice(tweak);
            q_buf.resize(t + pad_len, 0u8);
            q_buf.push(round);
            let right_num = num_from_radix(active_right, self.radix);
            let right_be = big_to_fixed_be(&right_num, b);
            q_buf.extend_from_slice(&right_be);

            // R = PRF(P || Q) using AES-256-CBC-MAC (IV = 0^16)
            let r = aes256_cbc_mac(&cipher, &p, &q_buf);

            // S = first d bytes of R || CIPH(R xor [1]^16) || CIPH(R xor [2]^16) || ...
            s_buf.clear();
            s_buf.extend_from_slice(&r);
            let extra_blocks = d.div_ceil(16).saturating_sub(1);
            for j in 1..=extra_blocks {
                let mut blk = r;
                let j_bytes = (j as u128).to_be_bytes();
                for k in 0..16 {
                    blk[k] ^= j_bytes[k];
                }
                let mut aes_blk = Block::from(blk);
                cipher.encrypt_block(&mut aes_blk);
                s_buf.extend_from_slice(&aes_blk);
            }
            s_buf.truncate(d);

            let y = big_from_be(&s_buf);
            let y_mod = big_mod(&y, modulus);
            let left_num = num_from_radix(active_left, self.radix);

            let c_num = if encrypt {
                big_add_mod(&left_num, &y_mod, modulus)
            } else {
                big_sub_mod(&left_num, &y_mod, modulus)
            };
            let c_str = str_to_radix(&c_num, self.radix, m);

            if encrypt {
                a = b_half;
                b_half = c_str;
            } else {
                b_half = a;
                a = c_str;
            }
        }

        let mut out = Vec::with_capacity(n);
        out.extend_from_slice(&a);
        out.extend_from_slice(&b_half);
        Ok(out)
    }
}

fn aes256_cbc_mac(cipher: &Aes256, p: &[u8; 16], q: &[u8]) -> [u8; 16] {
    let mut state = Block::from(*p);
    cipher.encrypt_block(&mut state);
    for chunk in q.chunks_exact(16) {
        for i in 0..16 {
            state[i] ^= chunk[i];
        }
        cipher.encrypt_block(&mut state);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&state);
    out
}

// ── Minimal exact big-unsigned integer (base 2^32, little-endian limbs) ──────

#[derive(Clone, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn from_u32(v: u32) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            Self { limbs: vec![v] }
        }
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }
}

fn big_cmp(a: &BigUint, b: &BigUint) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    match a.limbs.len().cmp(&b.limbs.len()) {
        Ordering::Equal => {
            for i in (0..a.limbs.len()).rev() {
                match a.limbs[i].cmp(&b.limbs[i]) {
                    Ordering::Equal => continue,
                    non_eq => return non_eq,
                }
            }
            Ordering::Equal
        }
        non_eq => non_eq,
    }
}

fn big_add(a: &BigUint, b: &BigUint) -> BigUint {
    let max_len = a.limbs.len().max(b.limbs.len());
    let mut out = Vec::with_capacity(max_len + 1);
    let mut carry = 0u64;
    for i in 0..max_len {
        let av = u64::from(*a.limbs.get(i).unwrap_or(&0));
        let bv = u64::from(*b.limbs.get(i).unwrap_or(&0));
        let sum = av + bv + carry;
        out.push(sum as u32);
        carry = sum >> 32;
    }
    if carry > 0 {
        out.push(carry as u32);
    }
    let mut res = BigUint { limbs: out };
    res.normalize();
    res
}

/// Computes `a - b` assuming `a >= b`.
fn big_sub(a: &BigUint, b: &BigUint) -> BigUint {
    let mut out = Vec::with_capacity(a.limbs.len());
    let mut borrow = 0i64;
    for (i, &limb) in a.limbs.iter().enumerate() {
        let av = i64::from(limb);
        let bv = i64::from(*b.limbs.get(i).unwrap_or(&0));
        let mut diff = av - bv - borrow;
        if diff < 0 {
            diff += 1i64 << 32;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(diff as u32);
    }
    let mut res = BigUint { limbs: out };
    res.normalize();
    res
}

fn big_sub_one(a: &BigUint) -> BigUint {
    if a.is_zero() {
        return BigUint::zero();
    }
    big_sub(a, &BigUint::from_u32(1))
}

fn big_mul_u32(a: &BigUint, m: u32) -> BigUint {
    if a.is_zero() || m == 0 {
        return BigUint::zero();
    }
    let mut out = Vec::with_capacity(a.limbs.len() + 1);
    let mut carry = 0u64;
    let mul = u64::from(m);
    for &limb in &a.limbs {
        let prod = u64::from(limb) * mul + carry;
        out.push(prod as u32);
        carry = prod >> 32;
    }
    if carry > 0 {
        out.push(carry as u32);
    }
    let mut res = BigUint { limbs: out };
    res.normalize();
    res
}

fn big_div_rem_u32(a: &BigUint, d: u32) -> (BigUint, u32) {
    let mut q = vec![0u32; a.limbs.len()];
    let mut rem = 0u64;
    let div = u64::from(d);
    for i in (0..a.limbs.len()).rev() {
        let cur = (rem << 32) | u64::from(a.limbs[i]);
        q[i] = (cur / div) as u32;
        rem = cur % div;
    }
    let mut quot = BigUint { limbs: q };
    quot.normalize();
    (quot, rem as u32)
}

fn big_pow(base: u32, exp: usize) -> BigUint {
    let mut res = BigUint::from_u32(1);
    for _ in 0..exp {
        res = big_mul_u32(&res, base);
    }
    res
}

fn big_bit_len(a: &BigUint) -> usize {
    match a.limbs.last() {
        None => 0,
        Some(&top) => (a.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
    }
}

fn big_get_bit(a: &BigUint, bit_idx: usize) -> bool {
    let limb_idx = bit_idx / 32;
    let bit_off = bit_idx % 32;
    a.limbs
        .get(limb_idx)
        .map(|&w| ((w >> bit_off) & 1) == 1)
        .unwrap_or(false)
}

fn big_shl_one_add_bit(a: &mut BigUint, bit: bool) {
    let mut carry = u32::from(bit);
    for limb in &mut a.limbs {
        let next_carry = *limb >> 31;
        *limb = (*limb << 1) | carry;
        carry = next_carry;
    }
    if carry != 0 {
        a.limbs.push(carry);
    }
    a.normalize();
}

fn big_mod(a: &BigUint, m: &BigUint) -> BigUint {
    use core::cmp::Ordering;
    if big_cmp(a, m) == Ordering::Less {
        return a.clone();
    }
    let mut rem = BigUint::zero();
    let bits = big_bit_len(a);
    for bit_idx in (0..bits).rev() {
        big_shl_one_add_bit(&mut rem, big_get_bit(a, bit_idx));
        if big_cmp(&rem, m) != Ordering::Less {
            rem = big_sub(&rem, m);
        }
    }
    rem
}

fn big_add_mod(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    use core::cmp::Ordering;
    let s = big_add(a, b);
    if big_cmp(&s, m) != Ordering::Less {
        big_sub(&s, m)
    } else {
        s
    }
}

fn big_sub_mod(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    use core::cmp::Ordering;
    if big_cmp(a, b) != Ordering::Less {
        big_sub(a, b)
    } else {
        let s = big_add(a, m);
        big_sub(&s, b)
    }
}

fn big_from_be(bytes: &[u8]) -> BigUint {
    let mut limbs = Vec::with_capacity(bytes.len().div_ceil(4));
    let mut i = bytes.len();
    while i > 0 {
        let start = i.saturating_sub(4);
        let mut word = 0u32;
        for &byte in &bytes[start..i] {
            word = (word << 8) | u32::from(byte);
        }
        limbs.push(word);
        i = start;
    }
    let mut out = BigUint { limbs };
    out.normalize();
    out
}

fn big_to_fixed_be(a: &BigUint, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (byte_pos, slot) in out.iter_mut().rev().enumerate() {
        let limb_idx = byte_pos / 4;
        let shift = (byte_pos % 4) * 8;
        let limb = *a.limbs.get(limb_idx).unwrap_or(&0);
        *slot = ((limb >> shift) & 0xff) as u8;
    }
    out
}

fn num_from_radix(numerals: &[u8], radix: u32) -> BigUint {
    let mut acc = BigUint::zero();
    for &d in numerals {
        acc = big_mul_u32(&acc, radix);
        acc = big_add(&acc, &BigUint::from_u32(u32::from(d)));
    }
    acc
}

fn str_to_radix(val: &BigUint, radix: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut cur = val.clone();
    for slot in out.iter_mut().rev() {
        let (q, r) = big_div_rem_u32(&cur, radix);
        *slot = r as u8;
        cur = q;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_decimal(s: &str) -> Vec<u8> {
        s.bytes().map(|b| b - b'0').collect()
    }

    fn fmt_decimal(d: &[u8]) -> String {
        d.iter().map(|&x| (b'0' + x) as char).collect()
    }

    #[test]
    fn nist_sp_800_38g_ff1_aes256_sample_7_official_kat() {
        // Official NIST SP 800-38G FF1-AES256 Sample 7:
        // Key = 2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94
        // Radix = 10, T = "" (empty), PT = "0123456789" -> CT = "6657667009"
        let key: [u8; 32] =
            hex::decode("2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94")
                .unwrap()
                .try_into()
                .unwrap();

        let ff1 = Ff1Aes256::decimal(key);
        let pt = parse_decimal("0123456789");
        let ct = ff1.encrypt_numerals(b"", &pt).unwrap();
        assert_eq!(fmt_decimal(&ct), "6657667009");

        let recovered = ff1.decrypt_numerals(b"", &ct).unwrap();
        assert_eq!(recovered, pt);
    }

    #[test]
    fn ff1_aes256_formatted_ssn_pan_and_alphanumeric_radix36_roundtrip() {
        let key = [0x5Au8; 32];
        let ff1_dec = Ff1Aes256::decimal(key);
        let tweak = b"tenant:acme|col:ssn";

        let ssn = "123-45-6789";
        let enc_ssn = ff1_dec.encrypt_formatted_decimal(tweak, ssn).unwrap();
        assert_eq!(enc_ssn.len(), ssn.len());
        assert_eq!(&enc_ssn[3..4], "-");
        assert_eq!(&enc_ssn[6..7], "-");
        assert_ne!(enc_ssn, ssn);
        assert_eq!(
            ff1_dec.decrypt_formatted_decimal(tweak, &enc_ssn).unwrap(),
            ssn
        );

        // Domain separation: different tweak produces different ciphertext.
        let enc_other = ff1_dec
            .encrypt_formatted_decimal(b"tenant:beta|col:ssn", ssn)
            .unwrap();
        assert_ne!(enc_other, enc_ssn);

        // SP 800-38G Rev. 1 minimum domain size enforcement (10^4 < 10^6 fails closed).
        assert!(ff1_dec.encrypt_numerals_rev1(tweak, &[1, 2, 3, 4]).is_err());
        assert!(ff1_dec
            .encrypt_numerals_rev1(tweak, &[1, 2, 3, 4, 5, 6])
            .is_ok());

        // Radix-36 alphanumeric round-trip (19 symbols).
        let ff1_r36 = Ff1Aes256::new(key, 36).unwrap();
        let pt_r36: Vec<u8> = (0u8..19).collect();
        let ct_r36 = ff1_r36.encrypt_numerals(b"alnum-tweak", &pt_r36).unwrap();
        assert_ne!(ct_r36, pt_r36);
        assert_eq!(
            ff1_r36.decrypt_numerals(b"alnum-tweak", &ct_r36).unwrap(),
            pt_r36
        );
    }
}
