# Vendored `reed-solomon-erasure` 6.0.0

This tree is the crates.io `reed-solomon-erasure` 6.0.0 source (MIT), with one
security patch:

- `lru` dependency raised from `0.7.8` to `0.18.2`
- `LruCache::new` now takes a `NonZeroUsize` capacity, as required by `lru` 0.12+

`pqc-privacy` 0.1.8 still depended on the unpatched crates.io release, which pulls
`lru` 0.7.8 (`RUSTSEC-2026-0002`, `RUSTSEC-2026-0253`). `[patch.crates-io]` points
that dependency at this copy.
