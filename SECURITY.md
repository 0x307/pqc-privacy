# Security Policy

## Reporting a vulnerability

Email **security@0x307.com**. This address is monitored and routes to a human — not a
mailing list nobody reads.

Please do not open a public GitHub issue for a suspected vulnerability. Include as much
detail as you can: affected version, reproduction steps, and impact if known.

## Response window

Reports are acknowledged within **5 business days**. This is a best-effort
project with a single maintainer and no on-call rotation — see
[`STABILITY.md`](./STABILITY.md) for the full support posture. The response window above is
the one committed number in that posture; everything else is best-effort.

## Supported versions

This project ships `0.x`. Security fixes land on the latest published minor version. Older
`0.x` minors are not backported to, consistent with the stated stability policy.

## Dependency scanning

Dependencies are scanned with [`cargo-deny`](https://embarkstudios.github.io/cargo-deny/)
against the [`deny.toml`](./deny.toml) in this repo — advisories, licenses, bans, and
sources. It runs on every push to `main`, on pull requests, and on a weekly schedule
(Mondays 06:00 UTC), and a failure files a tracking issue rather than only turning a run
red. To reproduce locally:

```
cargo deny --config deny.toml check
```

`deny.toml` sets `all-features = true` on purpose. It scans the **full opt-in surface**,
not just the default build: a feature you *can* enable is one whose advisories you should
know about *before* you enable it, not after.

### Known and accepted advisories

**None.** `advisories.ignore` in `deny.toml` is empty and the `cargo-deny` workflow passes
on the full feature surface. A new advisory, license, ban or source finding turns the run
red and needs its own decision recorded here. The `CI` workflow is separate.

**RUSTSEC-2024-0384** (`instant`, unmaintained) was accepted from 2026-09-01 (0X3-119) and
is resolved in 0.1.6. It arrived through `reed-solomon-erasure`'s `std` feature, which pulls
`parking_lot` 0.11. The erasure code here needs only `reed_solomon_erasure::galois_8` and
`alloc`, so 0.1.6 uses the crate with `default-features = false` (it then uses a `spin`
mutex), which drops `parking_lot` and `instant` from every feature set. The `wasm` feature's
own `instant/wasm-bindgen` shim, which existed only to make that `parking_lot` work on
wasm, was removed with it. From 0.1.9 the `reed-solomon-erasure` dependency is gone; the
erasure layer is the in-crate code in `src/erasure/rs.rs`.

**RUSTSEC-2026-0620** (`curve25519-dalek` AVX-512 backend) no longer applies: from 0.1.6-rc.1
this crate requires `pqc-kem` 0.3.3-rc.1, which is on `x25519-dalek` 3 and `curve25519-dalek`
5.1.
