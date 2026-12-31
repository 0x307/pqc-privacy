# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to the breaking-change and deprecation rules in
[`STABILITY.md`](./STABILITY.md) rather than strict SemVer prior to `1.0.0` — see that
document for what counts as breaking inside `0.x`.

## [Unreleased]

## [0.1.10] - 2026-12-31

### Added

- `fpe::Ff1Aes256`: NIST SP 800-38G FF1 format-preserving encryption with AES-256, for radix 2 to 36, checked against NIST sample 7. The `_rev1` methods also enforce the 1,000,000 minimum domain size from the Revision 1 draft.
- `fpe::encrypt_digits`, `encrypt_formatted` and their inverses: a SHA3-512 Feistel cipher over decimal digits. This is not NIST FF1. Inputs shorter than two digits are returned unchanged.
- `fpe::derive_domain_tweak` and `fpe::deterministic_token_hex`.

## [0.1.9] - 2026-12-21

### Security

- Removed the `reed-solomon-erasure` dependency. Its newest release (6.0.0) requires `lru 0.7.8`, which carries RUSTSEC-2026-0002 and RUSTSEC-2026-0253 into every lockfile above this crate. The erasure layer is now an in-crate GF(2^8) Reed-Solomon code with no dependencies and no `unsafe`.

### Changed

- No API or wire change. The encoding matrix is the same Backblaze construction, so shards written by earlier versions still rebuild. Parity is checked byte for byte against vectors generated from `reed-solomon-erasure` 6.0.0, and every loss pattern up to the parity count is tested.

## [0.1.8] - 2026-12-17

### Changed

- Docs, README, examples and tests no longer name a specific chain; example DIDs use `did:example:`. No API, wire or behaviour change: the `wyqcc_did` field and the `wyqcc-l1-anchor` hash label are unchanged.

## [0.1.7] - 2026-12-11

### Changed

- Requires `pqc-kem` 0.4 and `pqc-sig` 0.6. No change to this crate's API or wire formats.

## [0.1.6] - 2026-12-03

The final release of 0.1.6. It carries everything in 0.1.6-rc.1 (below: `privacy::erasure`,
MSRV 1.87, the lockfile refresh, the `keyhop` relabel) plus a dependency fix for consumers
that build for `wasm32-unknown-unknown` or run `cargo deny`. No API change, and the wire
formats and behaviour are as in 0.1.5. `tests/byte_identity.rs` and every existing test pass
unchanged.

### Changed

- **`reed-solomon-erasure` is used with `default-features = false`** under every feature
  set, including `std` and `wasm`. Its `std` feature pulled in `parking_lot` 0.11 and
  `instant`, which is unmaintained (RUSTSEC-2024-0384). `privacy::erasure` and
  `vault::SanctuaryVault` use only `reed_solomon_erasure::galois_8` and `alloc`; without
  `std` the crate uses a `spin` mutex instead. `instant` and `parking_lot` are no longer in
  the dependency graph for any feature set.
- **The RUSTSEC-2024-0384 ignore is removed from `deny.toml`.** `advisories.ignore` is now
  empty and `cargo deny --all-features check` passes. SECURITY.md records the change.
- **The `wasm` feature no longer depends on `instant`** (`dep:instant` and
  `instant/wasm-bindgen`). That shim existed only to make `parking_lot` 0.11 work on wasm.
- **`rand` no longer enables its `getrandom` feature, and the `wasm` feature no longer enables
  `rand_core/getrandom`.** Nothing outside tests calls `OsRng` or `thread_rng()`: `rand` is
  used only for the `Rng` trait in `fhe`, and key generation takes a caller-supplied RNG.
  `getrandom` 0.2 has no `wasm32-unknown-unknown` backend without its `js` feature, so on
  0.1.6-rc.1 a downstream crate that depended on `pqc-privacy` and built for that target
  failed to compile unless it enabled `getrandom/js` itself. It now builds. Tests still get
  `OsRng` through the `rand` dev-dependency. The `wasm` feature keeps its own `getrandom`
  (`js`) and `getrandom` 0.4 (`wasm_js`) entries.

### Fixed

- `cargo update -p pin-project-lite` (0.2.17 to 0.2.19): 0.2.17 is yanked, which made
  `cargo deny` fail (`yanked = "deny"`). It is reached through `js-sys` under `wasm`.

### CI

- The WASM job also runs `cargo build --target wasm32-unknown-unknown --locked`, the
  default-feature build a downstream consumer gets, so the `getrandom` failure above cannot
  return unnoticed.

## [0.1.6-rc.1] - 2026-12-01

Adds `privacy::erasure`, moves the MSRV to 1.87 for a security fix, refreshes the lockfile
and relabels `keyhop` as experimental. The only API change is the addition of `erasure`:
nothing existing changed, and the wire formats and behaviour are as in 0.1.5.

### Added

- **`privacy::erasure`: Reed-Solomon k-of-n erasure coding on its own** (additive, no change
  to any existing item). `split(data, k, n)` returns `n` equal-length shards and
  `join(shards, k, n)` rebuilds the input from any `k` of them, `None` marking a lost one.
  It is the layer `vault::SanctuaryVault` already used, without the AES-GCM around it, and
  `SanctuaryVault` itself is unchanged. No encryption, hashing or randomness is on the path,
  and a present-but-altered shard is not detected. The input length must be a non-zero
  multiple of `k`, and no length is stored in the shards. Errors are the new `ErasureError`
  (invalid `k`/`n`, empty input, length not a multiple of `k`, wrong slot count, too few
  shards, unequal or empty shards); neither function panics on caller input. Tests cover
  every `k`-subset and every `(k-1)`-subset of every shape up to `n = 8`, with a control that
  adding one shard to a refused set rebuilds. `reed-solomon-erasure` builds for
  `wasm32-unknown-unknown`.

### Changed

- **MSRV raised from 1.85 to 1.87** (security exception, see `STABILITY.md` section 2).
  `ctutils` 0.4.4, the fix for RUSTSEC-2026-0385 (non-constant-time mask generation and
  `u128` comparisons, reached through `hybrid-array` and `ml-kem`), requires rustc 1.87.
  Rust 1.85 and 1.86 are dropped. Keeping 1.85 would have left every user on those versions
  resolving the vulnerable `ctutils` 0.4.2 with no warning. With the MSRV at 1.87 they get a
  clear compiler error and an upgrade instead. `pqc-sig` and `pqc-kem` already require 1.87.
  The CI job is now `MSRV (Rust 1.87.0, build + test)`.
- **Lockfile refresh:** `ctutils` 0.4.2 to 0.4.8, `pqc-sig` 0.5.0 to 0.5.2, `pqc-kem` 0.3.1
  to 0.3.3-rc.1. `tests/byte_identity.rs` passes unchanged.
- **`pqc-kem` requirement `0.3` to `0.3.3-rc.1`,** the first pqc-kem on `x25519-dalek` 3
  (`curve25519-dalek` 5.1), which clears RUSTSEC-2026-0620. A pre-release requirement for this
  release candidate; 0.1.6 final requires `pqc-kem` 0.3.3.
- `cargo deny --all-features check` passes. Its only ignore is the accepted RUSTSEC-2024-0384
  (`instant`, via `reed-solomon-erasure`), with the reason in `deny.toml` and `SECURITY.md`.

- Two `% 2 == 0` tests in `zk::snark` (Merkle sibling selection) are written as
  `is_multiple_of(2)`, because clippy with MSRV 1.87 flags the old form under `-D warnings`.
  Same result for every input.

### Documentation

- `STABILITY.md` gains the security exception to the breaking-change rules, worded as in
  `pqc-kem`.
- The README family table lists all nine crates, with `aethel-auth` as Preview, as in
  `pqc-sig` and `pqc-kem`. The crate-level docs carry the same table.
- **`keyhop` is relabelled experimental: not yet suitable for key establishment.** The README
  moves it out of "Real, standards-anchored cryptography" into its own "Experimental" group,
  and the crate docs, the module docs and the quickstart examples no longer call it key
  establishment. Documentation and comments only: no change to `keyhop`'s code, API or
  behaviour.

## [0.1.5] - 2026-10-22

Moves to `pqc-sig` 0.5. No change to the API, the wire formats or behaviour.

### Changed

- **Requires `pqc-sig = "0.5"`, up from 0.4.** pqc-sig 0.5 puts each signature algorithm
  behind a feature. This crate uses ML-DSA-65 only, so it now enables
  `features = ["ml-dsa"]`. SLH-DSA and its dependencies are no longer compiled in. The
  `std` feature still turns on `pqc-sig/std`, and the no_std and wasm builds are unchanged.
- No pqc-sig type appears in this crate's public API, so this is a patch release.
  `cargo semver-checks` against 0.1.4 reports no breaking change.
- Signatures and keys are byte-identical to 0.1.4. The new test `tests/byte_identity.rs`
  checks 14 signed outputs (stake keys and commitments, icosuple frames, tuple anchors,
  capability advertisements, signed key pairs) for fixed inputs against bytes generated by
  0.1.4. A signature made by 0.1.4 still verifies.

### Compatibility

- An app that still pins `pqc-sig` 0.4 keeps building. Cargo can hold pqc-sig 0.4 and 0.5
  side by side, and this crate passes no pqc-sig type across its API, so the two never
  meet. pqc-privacy 0.1.4 also stays available for anyone who needs it.
- The `pqc-sig` 0.4 line gets security fixes until 2027-05-31. After that it is
  unsupported, but it stays downloadable.
- No version of this crate or of pqc-sig was yanked for this release. See the version
  policy in `STABILITY.md`.

### Documentation

- `STABILITY.md` replaces its section on yanks with the version policy: we never yank, more
  than one line may be live, and a legacy line gets security patches for 6 months after
  its successor ships.

## [0.1.4] - 2026-09-30

Fixes installation. No change to the API, the wire formats or behaviour.

### Fixed

- **pqc-privacy 0.1.3 could not be installed.** It required `pqc-kem = "0.2"`, and every
  0.2.x release is yanked, so Cargo refused to resolve it for any new project. It now
  requires `pqc-kem = "0.3"`. No pqc-kem type appears in this crate's public API, and all
  tests pass unchanged, so this is a patch-level change. The key exchange is unchanged:
  `keyhop` and `mesh::keys` still use ML-KEM-768 directly, not pqc-kem 0.3's hybrid default.
- The lockfile moves off yanked `pqc-sig` 0.4.1 to 0.4.2.
- `deny.toml` records why RUSTSEC-2024-0384 (`instant`, unmaintained) is ignored: it arrives
  only through `reed-solomon-erasure` 6.0.0 and has no safe upgrade.

### Changed

- The crate builds with no clippy or rustdoc warnings, on default features and with
  `--all-features`, and CI now fails on any (`-D warnings`). The fixes are mechanical:
  needless borrows, struct-update syntax, doc links. Nothing a caller can observe.

## [0.1.3] - 2026-09-23

Documentation and metadata only. No change to the API, the wire formats or behaviour.

- The README opens with the crate's tier, MSRV, license and audit status, and ends with the
  0x307 crate family: the six crates with their tiers, the runnable examples in
  [0x307/examples](https://github.com/0x307/examples), and one audit statement shared by all
  of them. The same section is in the crate docs, so it renders on docs.rs.
- `Cargo.toml` sets `documentation` (docs.rs) and `homepage` (0x307.com/crates).
- `STABILITY.md` states when a version is yanked.
- The README is titled `pqc-privacy`, the published name, instead of `privacy` (the library's
  import name, which is unchanged).
- This repository now carries the 0.1.1 and 0.1.2 manifest changes; before this release it
  still showed the 0.1.0 manifest although the source matched.
- `Cargo.lock` moves from pqc-sig 0.4.0, now yanked, to 0.4.1. This lockfile only governs this
  repository's own builds; a crate that depends on this one resolves pqc-sig itself.

## [0.1.2] - 2026-09-10

- Requires pqc-sig 0.4. The 0.3.x releases of pqc-sig were yanked.

## [0.1.1] - 2026-09-04

- The crates.io description and keywords name what the crate ships (ML-KEM-768, ML-DSA-65,
  AES-GCM-256, Reed-Solomon sharding, onion routing, differential privacy) instead of the
  original research framing. No code change.

## [0.1.0] - 2026-09-03

- Initial publish. Requires pqc-sig 0.3, which closes the no_std dependency chain.

0.0.1, 0.1.0 and 0.1.1 are yanked.
