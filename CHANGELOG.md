# Changelog

This file lists the changes that matter to users of the crate. It follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Each release also states any change to:

- the minimum Rust version;
- the ciphertext format version written, or the default algorithm;
- the format versions and algorithms that can be decrypted.

## Unreleased

Nothing is published yet.

### Added

- Encryption and decryption of bytes and strings with XChaCha20-Poly1305, bound
  to a context.
- Keyrings with one current key and any number of decryption-only keys.
- Re-encryption of a ciphertext under the current key.
- Key generation, and a text form for keys.
- Key IDs, and reading the format version, algorithm and key ID of a ciphertext
  without a key.
- Version 1 of the [ciphertext format](format.md), still a draft, with test
  vectors.

### Compatibility

- Minimum Rust version: 1.88.
- Format version written: 1. Default algorithm: XChaCha20-Poly1305.
