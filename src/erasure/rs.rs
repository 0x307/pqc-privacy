//! Systematic Reed-Solomon over GF(2^8), in-crate.
//!
//! This replaces the `reed-solomon-erasure` dependency, whose newest release (6.0.0, 2022)
//! requires `lru 0.7.8` and so carries RUSTSEC-2026-0002 and RUSTSEC-2026-0253 into every
//! lockfile above it. The code here has no dependencies, no `unsafe`, and builds under
//! `no_std` with `alloc`.
//!
//! # Wire compatibility
//!
//! Shards written by `reed-solomon-erasure` (`galois_8`) must still rebuild, so the
//! construction is the same one it uses (the Backblaze construction):
//!
//! - field GF(2^8) with reducing polynomial `0x11D` and generator `2`;
//! - a Vandermonde matrix `V[r][c] = r^c` with `total` rows and `data` columns;
//! - the encoding matrix is `V` times the inverse of its top `data` rows, so the top `data`
//!   rows are the identity (data shards are stored verbatim) and the bottom `parity` rows
//!   generate the parity shards.
//!
//! The golden vectors in the tests were generated from `reed-solomon-erasure` 6.0.0 before it
//! was removed.
//!
//! This is erasure coding, not an integrity check: a present but altered shard is not
//! detected.

use alloc::{vec, vec::Vec};

/// Reducing polynomial x^8 + x^4 + x^3 + x^2 + 1.
const POLY: u16 = 0x11D;

const fn build_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= POLY;
        }
        i += 1;
    }
    // Repeat the cycle so `exp[log a + log b]` needs no modulo.
    let mut j = 255;
    while j < 512 {
        exp[j] = exp[j - 255];
        j += 1;
    }
    (exp, log)
}

static TABLES: ([u8; 512], [u8; 256]) = build_tables();

#[inline]
fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        TABLES.0[TABLES.1[a as usize] as usize + TABLES.1[b as usize] as usize]
    }
}

/// `a^n` in the field, with `a^0 == 1` for every `a`, including 0.
fn pow(a: u8, n: usize) -> u8 {
    if n == 0 {
        1
    } else if a == 0 {
        0
    } else {
        TABLES.0[(TABLES.1[a as usize] as usize * n) % 255]
    }
}

/// Multiplicative inverse. `a` must be non-zero.
#[inline]
fn inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    TABLES.0[255 - TABLES.1[a as usize] as usize]
}

/// `dst ^= c * src`, byte by byte.
fn mul_add(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    if c == 1 {
        for (d, s) in dst.iter_mut().zip(src) {
            *d ^= *s;
        }
        return;
    }
    let lc = TABLES.1[c as usize] as usize;
    for (d, s) in dst.iter_mut().zip(src) {
        if *s != 0 {
            *d ^= TABLES.0[TABLES.1[*s as usize] as usize + lc];
        }
    }
}

/// Why a [`ReedSolomon`] call refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RsError {
    /// Zero data shards.
    TooFewDataShards,
    /// Zero parity shards.
    TooFewParityShards,
    /// More than 256 shards in total.
    TooManyShards,
    /// The slice does not hold `data + parity` shards.
    WrongShardCount,
    /// A shard has length zero, or no shard is present.
    EmptyShard,
    /// Shards are not all the same length.
    ShardLengthMismatch,
    /// Fewer than `data` shards are present.
    TooFewShardsPresent,
}

/// A row-major matrix over GF(2^8).
struct Matrix {
    rows: usize,
    cols: usize,
    v: Vec<u8>,
}

impl Matrix {
    fn zero(rows: usize, cols: usize) -> Self {
        Matrix { rows, cols, v: vec![0u8; rows * cols] }
    }

    fn identity(n: usize) -> Self {
        let mut m = Matrix::zero(n, n);
        for i in 0..n {
            m.v[i * n + i] = 1;
        }
        m
    }

    fn vandermonde(rows: usize, cols: usize) -> Self {
        let mut m = Matrix::zero(rows, cols);
        for r in 0..rows {
            for c in 0..cols {
                // `rows <= 256`, so `r` fits in a byte.
                m.v[r * cols + c] = pow(r as u8, c);
            }
        }
        m
    }

    fn row(&self, r: usize) -> &[u8] {
        &self.v[r * self.cols..(r + 1) * self.cols]
    }

    fn mul(&self, other: &Matrix) -> Matrix {
        let mut out = Matrix::zero(self.rows, other.cols);
        for i in 0..self.rows {
            for k in 0..self.cols {
                let a = self.v[i * self.cols + k];
                if a == 0 {
                    continue;
                }
                for j in 0..other.cols {
                    out.v[i * other.cols + j] ^= mul(a, other.v[k * other.cols + j]);
                }
            }
        }
        out
    }

    /// Rows `from..to` as a new matrix.
    fn rows_range(&self, from: usize, to: usize) -> Matrix {
        Matrix { rows: to - from, cols: self.cols, v: self.v[from * self.cols..to * self.cols].to_vec() }
    }

    /// Gauss-Jordan inverse of a square matrix; `None` when it is singular.
    fn invert(&self) -> Option<Matrix> {
        let n = self.rows;
        debug_assert_eq!(n, self.cols);
        let mut a = Matrix { rows: n, cols: n, v: self.v.clone() };
        let mut b = Matrix::identity(n);
        for col in 0..n {
            let pivot = (col..n).find(|&r| a.v[r * n + col] != 0)?;
            if pivot != col {
                for j in 0..n {
                    a.v.swap(pivot * n + j, col * n + j);
                    b.v.swap(pivot * n + j, col * n + j);
                }
            }
            let scale = inv(a.v[col * n + col]);
            for j in 0..n {
                a.v[col * n + j] = mul(a.v[col * n + j], scale);
                b.v[col * n + j] = mul(b.v[col * n + j], scale);
            }
            for r in 0..n {
                if r == col {
                    continue;
                }
                let f = a.v[r * n + col];
                if f == 0 {
                    continue;
                }
                for j in 0..n {
                    let (x, y) = (mul(f, a.v[col * n + j]), mul(f, b.v[col * n + j]));
                    a.v[r * n + j] ^= x;
                    b.v[r * n + j] ^= y;
                }
            }
        }
        Some(b)
    }
}

/// A `data`-of-`data + parity` Reed-Solomon code.
pub(crate) struct ReedSolomon {
    data: usize,
    parity: usize,
    /// `(data + parity) x data`, top `data` rows the identity.
    matrix: Matrix,
}

impl ReedSolomon {
    /// Build a code. Both counts must be at least 1 and the total at most 256.
    pub(crate) fn new(data: usize, parity: usize) -> Result<Self, RsError> {
        if data == 0 {
            return Err(RsError::TooFewDataShards);
        }
        if parity == 0 {
            return Err(RsError::TooFewParityShards);
        }
        let total = data + parity;
        if total > 256 {
            return Err(RsError::TooManyShards);
        }
        let vm = Matrix::vandermonde(total, data);
        let top = vm.rows_range(0, data);
        // Distinct evaluation points make every `data x data` row selection invertible.
        let top_inv = top.invert().ok_or(RsError::TooFewDataShards)?;
        Ok(ReedSolomon { data, parity, matrix: vm.mul(&top_inv) })
    }

    fn total(&self) -> usize {
        self.data + self.parity
    }

    /// Fill the parity shards (the last `parity` entries) from the data shards.
    pub(crate) fn encode(&self, shards: &mut [Vec<u8>]) -> Result<(), RsError> {
        if shards.len() != self.total() {
            return Err(RsError::WrongShardCount);
        }
        let len = shards[0].len();
        if len == 0 {
            return Err(RsError::EmptyShard);
        }
        if shards.iter().any(|s| s.len() != len) {
            return Err(RsError::ShardLengthMismatch);
        }
        let (data, parity) = shards.split_at_mut(self.data);
        for (p, out) in parity.iter_mut().enumerate() {
            out.iter_mut().for_each(|b| *b = 0);
            let row = self.matrix.row(self.data + p);
            for (d, src) in data.iter().enumerate() {
                mul_add(out, src, row[d]);
            }
        }
        Ok(())
    }

    /// Rebuild every missing shard, data and parity, in place.
    pub(crate) fn reconstruct(&self, shards: &mut [Option<Vec<u8>>]) -> Result<(), RsError> {
        self.reconstruct_inner(shards, false)
    }

    /// Rebuild only the missing data shards, in place.
    #[allow(dead_code)]
    pub(crate) fn reconstruct_data(&self, shards: &mut [Option<Vec<u8>>]) -> Result<(), RsError> {
        self.reconstruct_inner(shards, true)
    }

    fn reconstruct_inner(
        &self,
        shards: &mut [Option<Vec<u8>>],
        data_only: bool,
    ) -> Result<(), RsError> {
        if shards.len() != self.total() {
            return Err(RsError::WrongShardCount);
        }
        let mut len = 0usize;
        let mut present = 0usize;
        for s in shards.iter().flatten() {
            if s.is_empty() {
                return Err(RsError::EmptyShard);
            }
            if present == 0 {
                len = s.len();
            } else if s.len() != len {
                return Err(RsError::ShardLengthMismatch);
            }
            present += 1;
        }
        if present == 0 {
            return Err(RsError::EmptyShard);
        }
        if present < self.data {
            return Err(RsError::TooFewShardsPresent);
        }
        let limit = if data_only { self.data } else { self.total() };
        if shards[..limit].iter().all(Option::is_some) {
            return Ok(());
        }

        // Missing data shards: solve with the first `data` present shards.
        let missing_data: Vec<usize> = (0..self.data).filter(|&i| shards[i].is_none()).collect();
        if !missing_data.is_empty() {
            let picked: Vec<usize> =
                (0..self.total()).filter(|&i| shards[i].is_some()).take(self.data).collect();
            let mut sub = Matrix::zero(self.data, self.data);
            for (r, &idx) in picked.iter().enumerate() {
                sub.v[r * self.data..(r + 1) * self.data].copy_from_slice(self.matrix.row(idx));
            }
            let decode = sub.invert().ok_or(RsError::TooFewShardsPresent)?;
            let mut rebuilt: Vec<(usize, Vec<u8>)> = Vec::with_capacity(missing_data.len());
            for &i in &missing_data {
                let mut out = vec![0u8; len];
                for (j, &idx) in picked.iter().enumerate() {
                    if let Some(src) = shards[idx].as_deref() {
                        mul_add(&mut out, src, decode.row(i)[j]);
                    }
                }
                rebuilt.push((i, out));
            }
            for (i, out) in rebuilt {
                shards[i] = Some(out);
            }
        }

        // Missing parity shards: re-encode from the (now complete) data shards.
        if !data_only {
            let missing_parity: Vec<usize> =
                (self.data..self.total()).filter(|&i| shards[i].is_none()).collect();
            let mut rebuilt: Vec<(usize, Vec<u8>)> = Vec::with_capacity(missing_parity.len());
            for &i in &missing_parity {
                let mut out = vec![0u8; len];
                for (j, shard) in shards.iter().take(self.data).enumerate() {
                    if let Some(src) = shard.as_deref() {
                        mul_add(&mut out, src, self.matrix.row(i)[j]);
                    }
                }
                rebuilt.push((i, out));
            }
            for (i, out) in rebuilt {
                shards[i] = Some(out);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(k: usize, len: usize, seed: u32) -> Vec<Vec<u8>> {
        let mut x = seed;
        (0..k)
            .map(|_| {
                (0..len)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 17;
                        x ^= x << 5;
                        (x >> 8) as u8
                    })
                    .collect()
            })
            .collect()
    }

    fn hex(bytes: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::new();
        for b in bytes {
            let _ = write!(s, "{:02x}", b);
        }
        s
    }

    /// (data, parity, shard length, seed, parity bytes) from `reed-solomon-erasure` 6.0.0.
    const GOLDEN: &[(usize, usize, usize, u32, &str)] = &[
        (1, 1, 5, 7, "e092c1526f"),
        (3, 2, 8, 11, "c3c401599d954c3d467debb96e073709"),
        (10, 4, 16, 13, "af5898b788bb6a9bcf5e329b56f2a3008bd033b682782d27de9b28e84e5dc37854f8b8e75a8298b176250cdfc66eece352609d3f45603c9afa716634af30b688"),
        (200, 56, 4, 17, "992381b9514083db7411a3b213c5505dc3030c57798a584d70b7b0cc62fc6ddbd9d8071354365ec31cbe41fc69922707254afb44c7a0f0b4de37d8895a6753774f9b4e3cbf8b88c42da5c2ca176edca95571ce618abc615eae21e929bf96295631fde95230bea688e697ee540502a7832f0814fede00c78a05a445560a6f6606cd899560ab1f05f7ab30efb1b96f1b547e9c1cb8a29953cb30fbed5840adaed9cee0ea873ec347d22c8b2934031dab3b4e619d391efe25a73d444bd4bcadceef0a827b92d8155b999f106c043adcaf766040e20e999d0b1476bc7cad0cabc6be"),
        (2, 1, 33, 19, "19931349c3e4c42a887bd383cb6e7f052bd459cf95930ecffdd8305ab54f351098"),
    ];

    #[test]
    fn parity_matches_reed_solomon_erasure_6_0_0() {
        for &(k, p, len, seed, want) in GOLDEN {
            let mut shards = data(k, len, seed);
            shards.extend((0..p).map(|_| vec![0u8; len]));
            ReedSolomon::new(k, p).unwrap().encode(&mut shards).unwrap();
            let got: Vec<u8> = shards[k..].iter().flatten().copied().collect();
            assert_eq!(hex(&got), want, "k={k} parity={p}");
        }
    }

    #[test]
    fn field_tables_are_consistent() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1);
            assert_eq!(mul(a, 1), a);
            assert_eq!(mul(a, 0), 0);
        }
        assert_eq!(pow(0, 0), 1);
        assert_eq!(pow(2, 8), 0x1D);
    }

    #[test]
    fn every_loss_pattern_rebuilds() {
        // 4 data + 3 parity: every subset of up to 3 lost shards.
        let (k, p, len) = (4usize, 3usize, 19usize);
        let rs = ReedSolomon::new(k, p).unwrap();
        let mut full = data(k, len, 99);
        full.extend((0..p).map(|_| vec![0u8; len]));
        rs.encode(&mut full).unwrap();
        for mask in 0u32..(1 << (k + p)) {
            if mask.count_ones() as usize > p {
                continue;
            }
            for data_only in [false, true] {
                let mut slots: Vec<Option<Vec<u8>>> = full
                    .iter()
                    .enumerate()
                    .map(|(i, s)| if mask >> i & 1 == 1 { None } else { Some(s.clone()) })
                    .collect();
                if data_only {
                    rs.reconstruct_data(&mut slots).unwrap();
                    for i in 0..k {
                        assert_eq!(slots[i].as_ref(), Some(&full[i]), "mask {mask:b}");
                    }
                } else {
                    rs.reconstruct(&mut slots).unwrap();
                    for i in 0..k + p {
                        assert_eq!(slots[i].as_ref(), Some(&full[i]), "mask {mask:b}");
                    }
                }
            }
        }
    }

    #[test]
    fn max_shape_rebuilds() {
        let (k, p, len) = (200usize, 56usize, 3usize);
        let rs = ReedSolomon::new(k, p).unwrap();
        let mut full = data(k, len, 5);
        full.extend((0..p).map(|_| vec![0u8; len]));
        rs.encode(&mut full).unwrap();
        let mut slots: Vec<Option<Vec<u8>>> = full.iter().cloned().map(Some).collect();
        for i in (0..k + p).step_by(5).take(p) {
            slots[i] = None;
        }
        rs.reconstruct(&mut slots).unwrap();
        for i in 0..k + p {
            assert_eq!(slots[i].as_ref(), Some(&full[i]));
        }
    }

    #[test]
    fn refuses_bad_input() {
        assert_eq!(ReedSolomon::new(0, 1).err(), Some(RsError::TooFewDataShards));
        assert_eq!(ReedSolomon::new(1, 0).err(), Some(RsError::TooFewParityShards));
        assert_eq!(ReedSolomon::new(200, 57).err(), Some(RsError::TooManyShards));
        let rs = ReedSolomon::new(2, 1).unwrap();
        assert_eq!(rs.encode(&mut [vec![1], vec![2]]), Err(RsError::WrongShardCount));
        assert_eq!(rs.encode(&mut [vec![], vec![], vec![]]), Err(RsError::EmptyShard));
        assert_eq!(
            rs.encode(&mut [vec![1], vec![2, 3], vec![0]]),
            Err(RsError::ShardLengthMismatch)
        );
        let mut few = [Some(vec![1u8]), None, None];
        assert_eq!(rs.reconstruct(&mut few), Err(RsError::TooFewShardsPresent));
        let mut uneven = [Some(vec![1u8]), Some(vec![1u8, 2]), None];
        assert_eq!(rs.reconstruct(&mut uneven), Err(RsError::ShardLengthMismatch));
    }
}
