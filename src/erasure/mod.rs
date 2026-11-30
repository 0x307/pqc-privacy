//! Reed-Solomon k-of-n erasure coding, on its own.
//!
//! This is the erasure layer that [`vault::SanctuaryVault`](crate::vault::SanctuaryVault)
//! uses, exposed without the AES-GCM encryption around it. [`split`] cuts a byte string into
//! `n` equal-length shards so that any `k` of them rebuild it; [`join`] rebuilds it from a
//! slice of shard slots, where a lost shard is `None`.
//!
//! # What this module is, and is not
//!
//! - **Erasure coding only.** No encryption, no hashing, no randomness. [`split`] is a pure
//!   function of its arguments: the same input always gives the same shards.
//! - **Not an integrity check.** A shard that is present but altered is not detected. If you
//!   need to know a shard is intact, authenticate it yourself and pass `None` for any shard
//!   that fails.
//! - **Not confidential.** The first `k` shards are the input, cut into `k` pieces. Encrypt
//!   before splitting if the content is secret.
//! - **No padding and no length header.** The input length must be a multiple of `k`, so
//!   every shard is exactly `data.len() / k` bytes and [`join`] returns exactly the bytes
//!   that went in. A caller whose data is not a multiple of `k` pads it and records the
//!   true length itself.
//!
//! # Shard order
//!
//! The position of a shard in the vector [`split`] returns is its identity: pass it back to
//! [`join`] at the same index. Indices `0..k` are the data shards, `k..n` are parity.
//!
//! ```
//! use privacy::erasure::{join, split};
//!
//! let data = b"twelve bytes".to_vec();
//! let shards = split(&data, 3, 5).unwrap();
//! assert_eq!(shards.len(), 5);
//!
//! // Lose two shards; any three still rebuild.
//! let mut slots: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
//! slots[0] = None;
//! slots[3] = None;
//! assert_eq!(join(&slots, 3, 5).unwrap(), data);
//! ```

use alloc::{vec, vec::Vec};
use core::fmt;
use reed_solomon_erasure::galois_8::ReedSolomon;

/// The largest `n` this layer supports: the field is GF(2^8), so at most 256 shards.
pub const MAX_SHARDS: usize = 256;

/// Why [`split`] or [`join`] refused.
///
/// Every refusal is one of these; neither function panics on caller input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErasureError {
    /// `k` is zero, `n` is smaller than `k`, or `n` is above [`MAX_SHARDS`].
    InvalidParameters {
        /// Shards needed to rebuild.
        k: usize,
        /// Total shards.
        n: usize,
    },
    /// [`split`] was given no bytes.
    EmptyInput,
    /// [`split`] was given a length that is not a multiple of `k`.
    LengthNotMultipleOfK {
        /// Input length in bytes.
        len: usize,
        /// Shards needed to rebuild.
        k: usize,
    },
    /// [`join`] was given a slice whose length is not `n`.
    WrongShardCount {
        /// Slots given.
        got: usize,
        /// Slots expected (`n`).
        expected: usize,
    },
    /// [`join`] was given fewer than `k` shards.
    TooFewShards {
        /// Shards present.
        got: usize,
        /// Shards needed (`k`).
        needed: usize,
    },
    /// Two present shards have different lengths.
    UnequalShardLengths,
    /// A present shard is empty.
    EmptyShard,
}

impl fmt::Display for ErasureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParameters { k, n } => write!(
                f,
                "invalid erasure parameters k={k}, n={n} (need 1 <= k <= n <= {MAX_SHARDS})"
            ),
            Self::EmptyInput => f.write_str("erasure input is empty"),
            Self::LengthNotMultipleOfK { len, k } => {
                write!(f, "input length {len} is not a multiple of k={k}")
            }
            Self::WrongShardCount { got, expected } => {
                write!(f, "got {got} shard slots, expected n={expected}")
            }
            Self::TooFewShards { got, needed } => {
                write!(f, "too few shards: {got} present, {needed} needed")
            }
            Self::UnequalShardLengths => f.write_str("present shards differ in length"),
            Self::EmptyShard => f.write_str("a present shard is empty"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ErasureError {}

fn check_params(k: usize, n: usize) -> Result<(), ErasureError> {
    if k == 0 || n < k || n > MAX_SHARDS {
        return Err(ErasureError::InvalidParameters { k, n });
    }
    Ok(())
}

/// Split `data` into `n` equal-length shards, any `k` of which rebuild it.
///
/// `data.len()` must be a non-zero multiple of `k`. Every shard is `data.len() / k` bytes.
/// Shards `0..k` are the input cut into `k` consecutive pieces; shards `k..n` are parity.
/// With `k == n` there is no parity and all shards are needed.
pub fn split(data: &[u8], k: usize, n: usize) -> Result<Vec<Vec<u8>>, ErasureError> {
    check_params(k, n)?;
    if data.is_empty() {
        return Err(ErasureError::EmptyInput);
    }
    if !data.len().is_multiple_of(k) {
        return Err(ErasureError::LengthNotMultipleOfK { len: data.len(), k });
    }
    let shard_len = data.len() / k;

    let mut shards: Vec<Vec<u8>> = data.chunks(shard_len).map(|c| c.to_vec()).collect();
    let parity = n - k;
    if parity > 0 {
        shards.extend((0..parity).map(|_| vec![0u8; shard_len]));
        // k >= 1, parity >= 1, k + parity <= 256 and shard_len >= 1 were checked above, so
        // construction and encoding cannot fail. The error is still mapped, not unwrapped.
        let rs = ReedSolomon::new(k, parity)
            .map_err(|_| ErasureError::InvalidParameters { k, n })?;
        rs.encode(&mut shards)
            .map_err(|_| ErasureError::InvalidParameters { k, n })?;
    }
    Ok(shards)
}

/// Rebuild the input of a [`split`] from at least `k` of its `n` shards.
///
/// `shards` must have exactly `n` slots, with each shard at the index [`split`] gave it and
/// `None` for a missing one. Present shards must all have the same non-zero length. Returns
/// the original bytes, `k * shard_len` of them.
pub fn join(shards: &[Option<Vec<u8>>], k: usize, n: usize) -> Result<Vec<u8>, ErasureError> {
    check_params(k, n)?;
    if shards.len() != n {
        return Err(ErasureError::WrongShardCount { got: shards.len(), expected: n });
    }
    let present = shards.iter().flatten().count();
    if present < k {
        return Err(ErasureError::TooFewShards { got: present, needed: k });
    }
    let mut lens = shards.iter().flatten().map(Vec::len);
    // `present >= k >= 1`, so there is a first length.
    let shard_len = lens.next().unwrap_or(0);
    if shard_len == 0 {
        return Err(ErasureError::EmptyShard);
    }
    if lens.any(|l| l != shard_len) {
        return Err(ErasureError::UnequalShardLengths);
    }

    let mut slots: Vec<Option<Vec<u8>>> = shards.to_vec();
    if n > k {
        let rs = ReedSolomon::new(k, n - k)
            .map_err(|_| ErasureError::InvalidParameters { k, n })?;
        rs.reconstruct_data(&mut slots)
            .map_err(|_| ErasureError::TooFewShards { got: present, needed: k })?;
    }
    // With k == n there is no parity: `present >= k` means every slot is filled.
    let mut out = Vec::with_capacity(k * shard_len);
    for slot in &slots[..k] {
        match slot {
            Some(s) => out.extend_from_slice(s),
            None => return Err(ErasureError::TooFewShards { got: present, needed: k }),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic, non-repeating-looking test bytes (no RNG anywhere in this module).
    fn sample(len: usize, salt: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(salt).wrapping_add((i >> 3) as u8))
            .collect()
    }

    fn slots_for(shards: &[Vec<u8>], mask: u32) -> Vec<Option<Vec<u8>>> {
        shards
            .iter()
            .enumerate()
            .map(|(i, s)| if mask & (1 << i) != 0 { Some(s.clone()) } else { None })
            .collect()
    }

    // M1-03 AC 1: for n <= 8 and every k in 1..=n, every k-subset rebuilds exactly, every
    // (k-1)-subset is refused, and adding one shard to a refused set rebuilds (control).
    #[test]
    fn every_k_subset_rebuilds_every_k_minus_1_subset_is_refused_with_control() {
        let mut k_subsets = 0usize;
        let mut refused_subsets = 0usize;
        for n in 1..=8usize {
            for k in 1..=n {
                let data = sample(k * 7, (n * 16 + k) as u8);
                let shards = split(&data, k, n).unwrap();
                assert_eq!(shards.len(), n);
                for mask in 0u32..(1 << n) {
                    let count = mask.count_ones() as usize;
                    let slots = slots_for(&shards, mask);
                    if count >= k {
                        let got = join(&slots, k, n)
                            .unwrap_or_else(|e| panic!("n={n} k={k} mask={mask:b}: {e}"));
                        assert_eq!(got, data, "n={n} k={k} mask={mask:b}");
                        if count == k {
                            k_subsets += 1;
                        }
                    } else if count + 1 == k {
                        assert_eq!(
                            join(&slots, k, n),
                            Err(ErasureError::TooFewShards { got: count, needed: k }),
                            "n={n} k={k} mask={mask:b}"
                        );
                        refused_subsets += 1;
                        // Control: add any one missing shard to the refused set.
                        for add in 0..n {
                            if mask & (1 << add) == 0 {
                                let ctl = slots_for(&shards, mask | (1 << add));
                                assert_eq!(
                                    join(&ctl, k, n).unwrap(),
                                    data,
                                    "control n={n} k={k} mask={mask:b} add={add}"
                                );
                            }
                        }
                    } else {
                        assert!(join(&slots, k, n).is_err(), "n={n} k={k} mask={mask:b}");
                    }
                }
            }
        }
        // Guard against the loops silently doing nothing: C(n,k) summed over n<=8, k<=n
        // and C(n,k-1) summed over the same range.
        assert_eq!(k_subsets, 502);
        assert_eq!(refused_subsets, 502);
    }

    // The refusal must come from the code under test, not from a bad fixture: the same
    // shards, all present, rebuild.
    #[test]
    fn all_shards_present_rebuilds() {
        let data = sample(40, 9);
        let shards = split(&data, 5, 8).unwrap();
        let all: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        assert_eq!(join(&all, 5, 8).unwrap(), data);
    }

    // M1-03 AC 2a: all shards of one split have the same length, data.len() / k.
    #[test]
    fn shards_are_equal_length() {
        for n in 1..=8usize {
            for k in 1..=n {
                for mult in [1usize, 2, 13] {
                    let data = sample(k * mult, 3);
                    let shards = split(&data, k, n).unwrap();
                    assert_eq!(shards.len(), n);
                    for s in &shards {
                        assert_eq!(s.len(), mult, "n={n} k={k}");
                    }
                }
            }
        }
    }

    // M1-03 AC 2b: a length that is not a multiple of k is refused, for every residue.
    // Control: the nearest multiple is accepted.
    #[test]
    fn length_not_multiple_of_k_is_refused() {
        for n in 2..=8usize {
            for k in 2..=n {
                for rem in 1..k {
                    let len = k * 4 + rem;
                    assert_eq!(
                        split(&sample(len, 1), k, n),
                        Err(ErasureError::LengthNotMultipleOfK { len, k }),
                        "n={n} k={k} len={len}"
                    );
                }
                assert!(split(&sample(k * 4, 1), k, n).is_ok());
                assert!(split(&sample(k * 5, 1), k, n).is_ok());
            }
        }
        // k = 1 divides every length.
        assert!(split(&sample(1, 1), 1, 3).is_ok());
        assert!(split(&sample(7, 1), 1, 3).is_ok());
    }

    // The shards carry no length: join returns exactly the bytes that went in.
    #[test]
    fn no_length_is_encoded_in_the_shards() {
        let data = vec![0u8; 24];
        let shards = split(&data, 4, 6).unwrap();
        assert!(shards.iter().all(|s| s.len() == 6));
        let slots: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        assert_eq!(join(&slots, 4, 6).unwrap(), data);
    }

    // M1-03 AC 3: erasure coding only. Behavioural half: split is a pure function (no
    // randomness), and the first k shards are the plaintext pieces (no encryption).
    #[test]
    fn split_is_deterministic_and_systematic() {
        let data = sample(48, 77);
        let a = split(&data, 6, 9).unwrap();
        let b = split(&data, 6, 9).unwrap();
        assert_eq!(a, b);
        let joined: Vec<u8> = a[..6].concat();
        assert_eq!(joined, data);
        // Parity is not a copy of the data: the layer did something.
        assert!(a[6..].iter().all(|p| !a[..6].contains(p)));
    }

    // M1-03 AC 3: structural half. The module's own source (everything before its test
    // module) names no hash, cipher, KDF or RNG. A positive control proves the scan can
    // see such a name when one is present.
    #[test]
    fn module_source_names_no_crypto_hash_or_rng() {
        const SRC: &str = include_str!("mod.rs");
        let production = SRC.split("#[cfg(test)]").next().unwrap();
        let banned = [
            "sha2", "sha3", "blake3", "aes_gcm", "aes-gcm", "chacha", "hkdf", "rand::", "rand_core", "getrandom",
            "OsRng", "keyhop", "Digest", "zeroize",
        ];
        for word in banned {
            assert!(!production.contains(word), "erasure module mentions {word}");
        }
        let control = "use sha2::Sha256;";
        assert!(banned.iter().any(|w| control.contains(w)));
    }

    #[test]
    fn invalid_parameters_are_refused() {
        let d = sample(8, 0);
        let one = Some(vec![1u8; 2]);
        for (k, n) in [(0, 0), (0, 3), (4, 3), (1, MAX_SHARDS + 1)] {
            assert_eq!(split(&d, k, n), Err(ErasureError::InvalidParameters { k, n }));
            let slots = vec![one.clone(); n.min(10)];
            assert_eq!(join(&slots, k, n), Err(ErasureError::InvalidParameters { k, n }));
        }
        // Boundary control: 256 shards is the largest accepted n.
        let big = split(&sample(2, 0), 2, MAX_SHARDS).unwrap();
        assert_eq!(big.len(), MAX_SHARDS);
        let mut slots: Vec<Option<Vec<u8>>> = vec![None; MAX_SHARDS];
        slots[255] = Some(big[255].clone());
        slots[200] = Some(big[200].clone());
        assert_eq!(join(&slots, 2, MAX_SHARDS).unwrap(), sample(2, 0));
    }

    #[test]
    fn empty_input_is_refused() {
        assert_eq!(split(&[], 2, 3), Err(ErasureError::EmptyInput));
        assert_eq!(split(&[], 1, 1), Err(ErasureError::EmptyInput));
    }

    #[test]
    fn join_refuses_malformed_slots() {
        let data = sample(12, 5);
        let shards = split(&data, 3, 5).unwrap();
        let full: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
        assert!(join(&full, 3, 5).is_ok());

        // Wrong slot count, both directions.
        assert_eq!(
            join(&full[..4], 3, 5),
            Err(ErasureError::WrongShardCount { got: 4, expected: 5 })
        );
        let mut long = full.clone();
        long.push(None);
        assert_eq!(
            join(&long, 3, 5),
            Err(ErasureError::WrongShardCount { got: 6, expected: 5 })
        );

        // Unequal lengths among present shards.
        let mut ragged = full.clone();
        ragged[1] = Some(vec![0u8; 3]);
        assert_eq!(join(&ragged, 3, 5), Err(ErasureError::UnequalShardLengths));

        // Empty shards.
        let empties: Vec<Option<Vec<u8>>> = vec![Some(vec![]); 5];
        assert_eq!(join(&empties, 3, 5), Err(ErasureError::EmptyShard));
    }

    // k == n has no parity, so every shard is needed.
    #[test]
    fn k_equals_n_needs_every_shard() {
        let data = sample(15, 2);
        let shards = split(&data, 5, 5).unwrap();
        assert_eq!(shards.concat(), data);
        let mut slots: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        assert_eq!(join(&slots, 5, 5).unwrap(), data);
        slots[2] = None;
        assert_eq!(join(&slots, 5, 5), Err(ErasureError::TooFewShards { got: 4, needed: 5 }));
    }

    // A larger shape than the exhaustive test covers, with the default vault geometry.
    #[test]
    fn default_vault_geometry_survives_five_losses() {
        let data = sample(10 * 100, 200);
        let shards = split(&data, crate::vault::DEFAULT_K, crate::vault::DEFAULT_N).unwrap();
        let mut slots: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        for i in [0, 3, 7, 11, 14] {
            slots[i] = None;
        }
        assert_eq!(join(&slots, 10, 15).unwrap(), data);
        slots[1] = None;
        assert!(join(&slots, 10, 15).is_err());
    }
}
