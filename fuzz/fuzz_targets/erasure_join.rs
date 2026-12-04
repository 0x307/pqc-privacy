//! `privacy::erasure::join` with hostile shard sets, and `split` then `join` round trips.
//! Never panic. Three modes, picked by the low two bits of the first byte.
//!
//! Layout: `mode(1) k(1) n(1) rest`. When bit 7 of `mode` is set, `k` and `n` are used as
//! given (so zero, `n < k`, `n > 256` all reach `join`); otherwise they are mapped to
//! `k = 1 + k % 24`, `n = k + n % 24`.
//!
//! * mode 0, arbitrary slots: `rest` is one tag byte per slot (`n` slots, at most 300),
//!   each followed by its bytes. Tag bit 0 clear is a missing shard. Otherwise the shard
//!   length is `(tag >> 1) % 33` and its bytes follow. This reaches wrong counts, unequal
//!   and empty shards, and duplicate shards at different indices.
//! * mode 1, round trip: `rest` is `mask(8, LE)` then the data, cut to a multiple of `k`.
//!   Shards whose mask bit is set are kept. With at least `k` kept, `join` must return the
//!   data. With fewer, it must refuse.
//! * mode 2, mixed splits: `rest` is `mask(8, LE)` then two buffers of equal length (the
//!   rest cut in half, each cut to a multiple of `k`). Bit `i` of the mask takes slot `i`
//!   from the second split instead of the first. The result may be anything but a panic;
//!   if no slot came from the second split and at least `k` are present, it must equal the
//!   first buffer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use privacy::erasure::{join, split};

fn slots(shards: &[Vec<u8>], keep: impl Fn(usize) -> bool) -> Vec<Option<Vec<u8>>> {
    shards
        .iter()
        .enumerate()
        .map(|(i, s)| keep(i).then(|| s.clone()))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let (mode, kb, nb, rest) = (data[0], data[1], data[2], &data[3..]);
    let (k, n) = if mode & 0x80 != 0 {
        (kb as usize, nb as usize)
    } else {
        let k = 1 + kb as usize % 24;
        (k, k + nb as usize % 24)
    };

    match mode & 3 {
        0 => {
            let mut rest = rest;
            let mut slot_vec: Vec<Option<Vec<u8>>> = Vec::new();
            for _ in 0..n.min(300) {
                let Some((&tag, tail)) = rest.split_first() else {
                    break;
                };
                rest = tail;
                if tag & 1 == 0 {
                    slot_vec.push(None);
                } else {
                    let len = ((tag >> 1) % 33) as usize;
                    let take = len.min(rest.len());
                    let mut shard = rest[..take].to_vec();
                    shard.resize(len, 0);
                    rest = &rest[take..];
                    slot_vec.push(Some(shard));
                }
            }
            let _ = join(&slot_vec, k, n);
            // Also with the slot count forced to n, which is where the shard checks run.
            slot_vec.resize(n.min(300), None);
            let _ = join(&slot_vec, k, n);
        }
        1 => {
            if mode & 0x80 != 0 || rest.len() < 9 {
                return;
            }
            let mask = u64::from_le_bytes(rest[..8].try_into().unwrap());
            let body = &rest[8..];
            let body = &body[..body.len() / k * k];
            if body.is_empty() {
                assert!(split(body, k, n).is_err());
                return;
            }
            let shards = split(body, k, n).expect("valid parameters and length must split");
            assert_eq!(shards.len(), n);
            assert!(shards.iter().all(|s| s.len() == body.len() / k));
            assert_eq!(shards[..k].concat(), body, "first k shards are the data");
            let kept = slots(&shards, |i| mask >> i & 1 == 1);
            let present = kept.iter().flatten().count();
            let out = join(&kept, k, n);
            if present >= k {
                assert_eq!(out.expect("k intact shards must rebuild"), body);
            } else {
                assert!(out.is_err(), "fewer than k shards must be refused");
            }
        }
        _ => {
            if mode & 0x80 != 0 || rest.len() < 8 + 2 * k {
                return;
            }
            let mask = u64::from_le_bytes(rest[..8].try_into().unwrap());
            let body = &rest[8..];
            let half = (body.len() / 2) / k * k;
            let (a, b) = (&body[..half], &body[half..half * 2]);
            if a.is_empty() {
                return;
            }
            let (sa, sb) = (split(a, k, n).unwrap(), split(b, k, n).unwrap());
            let mixed: Vec<Option<Vec<u8>>> = (0..n)
                .map(|i| Some(if mask >> i & 1 == 1 { sb[i].clone() } else { sa[i].clone() }))
                .collect();
            let drop_mask = mask.rotate_left(17);
            let holes: Vec<Option<Vec<u8>>> = mixed
                .iter()
                .enumerate()
                .map(|(i, s)| if drop_mask >> i & 1 == 1 { None } else { s.clone() })
                .collect();
            let _ = join(&mixed, k, n);
            let _ = join(&holes, k, n);
            if mask & ((1u64 << n.min(63)) - 1) == 0 && n <= 63 {
                assert_eq!(join(&mixed, k, n).unwrap(), a, "unmixed shards must rebuild");
            }
        }
    }
});
