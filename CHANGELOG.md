# Changelog

This file lists the changes that matter to users of the crate. It follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Each release also states any change to:

- the minimum Rust version;
- the ciphertext format version written, or the default algorithm;
- the format versions and algorithms that can be decrypted;
- the fingerprint versions and algorithms supported, or the default one.

## 0.3.0 - 2026-12-19

### Added

- `Algorithm::Xaes256Gcm`: encryption with
  [XAES-256-GCM](https://c2sp.org/XAES-256-GCM), for those who have to use AES.
  The default does not change, and this does not provide FIPS 140 validation.
- XAES-256-GCM in version 1 of the [ciphertext format](format.md#xaes-256-gcm),
  with test vectors.

### Compatibility

- Algorithms that can be decrypted: XChaCha20-Poly1305 and XAES-256-GCM. Earlier
  releases report XAES-256-GCM as an unsupported algorithm. Deploy this release
  everywhere before choosing it.
- The ciphertext format version written, the default algorithm, the fingerprint
  format and the minimum Rust version do not change.
- On Rust 1.88, Cargo can select a version of `aes` that needs Rust 1.89. Select
  an earlier one with `cargo update -p aes --precise 0.9.2`.

## 0.2.0 - 2026-12-19

### Changed

- **Breaking**: `KeyringBuilder::decryption_only` is now
  `KeyringBuilder::secondary`. The old name is removed. Such a key also finds
  fingerprints.

### Added

- Keyed fingerprints, which recognise a value without storing it:
  `Keyring::fingerprint` computes the one to store, and `Keyring::fingerprints`
  those to search for.
- `KeyringBuilder::fingerprint_algorithm`.
- Version 1 of the [fingerprint format](format.md#fingerprints), with test
  vectors.

### Compatibility

- Fingerprint version written: 1. Default fingerprint algorithm: HMAC-SHA-256.
- The ciphertext format, its default algorithm and the minimum Rust version do
  not change.

## 0.1.0 - 2026-12-17

First release.

### Added

- Encryption and decryption of bytes and strings with XChaCha20-Poly1305, bound
  to a context.
- Keyrings with one current key and any number of decryption-only keys.
- Re-encryption of a ciphertext under the current key.
- Key generation, and a text form for keys.
- Key IDs, and reading the format version, algorithm and key ID of a ciphertext
  without a key.
- Version 1 of the [ciphertext format](format.md), with test vectors.

### Compatibility

- Minimum Rust version: 1.88.
- Format version written: 1. Default algorithm: XChaCha20-Poly1305.
