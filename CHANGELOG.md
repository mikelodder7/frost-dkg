# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

## [0.8.0] - 2026-12-03

### Changed

- Upgraded `elliptic-curve-tools` to 0.4, which wipes the signed scalar digits
  and point tables used by constant-time `sum_of_products`. The crate is
  re-exported as `frost_dkg::elliptic_curve_tools`, so this is a breaking
  change.
- Updated `bls12_381_plus` and `blstrs_plus` to 0.10.1, which use
  `elliptic-curve-tools` 0.4.

## [0.7.0] - 2026-11-29

### Changed

- Upgraded `bls12_381_plus` and `blstrs_plus` to 0.10, matching `blsful`
  4.2.0. These releases drop elliptic-curve 0.13 and with it crypto-bigint 0.5
  (RUSTSEC-2026-0387).
- BLS12-381 scalar hashing now uses `hash2curve` 0.14 and `sha2` 0.11. The
  `bls12_381_plus` and `blstrs_plus` features enable those crates instead of
  `sha2` 0.10, which is no longer a dependency. Hash outputs are unchanged.
- Raised the minimum supported Rust version to 1.88, required by `postcard`
  1.2.
- Updated dependencies to their latest compatible releases, including
  `curve25519-dalek` 5.1, `elliptic-curve` 0.14.3, `postcard` 1.2, and
  `rstest` 0.29 for tests.

## [0.6.0] - 2026-07-31

### Added

- Added validated parameter and reconstruction-set APIs.
- Added owned DKG results and opaque, transport-aware protocol messages.
- Added serialization support for participant state, with explicit guidance for
  protecting secret key material.
- Added BLS12-381 support through the `bls12_381_plus` and `blstrs_plus`
  backends.

### Changed

- Upgraded to `vsss-rs` 6.0.1 and RustCrypto's elliptic-curve 0.14 APIs.
- Updated the supported group features to `bls12_381_plus`, `blstrs_plus`,
  `curve25519-dalek`, `ed448`, `k256`, `p256`, and `p384`.
- Raised the minimum supported Rust version to 1.87 and adopted Rust edition
  2024.
- Strengthened protocol input validation and transcript handling.

### Removed

- Removed the `bls`, `curve25519`, and `jubjub` features and their legacy
  backends.
