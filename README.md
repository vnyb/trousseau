<img src="assets/logo/logo-banner.svg" alt="Trousseau logo" width="400">

# Trousseau

A Rust library that encrypts secrets before an application stores them, and
decrypts them when it reads them back.

> **Status: in development.** Nothing is published yet. The API, the
> specification and the ciphertext format can still change.

## Goals

- **Hard to misuse**: the only cryptographic choice is the algorithm, and it has
  a safe default.
- **Key rotation**: one key encrypts, and several can decrypt.
- **Bound to a context**: a ciphertext made for one use or one record cannot be
  decrypted for another.
- **Stable format**: versioned and documented, so that other implementations can
  read it.

Trousseau does not store keys, derive them from passwords or hash passwords. The
[specification](spec.md) gives the full scope, the threat model and the
requirements. The [ciphertext format](format.md) describes every byte, with test
vectors for other implementations.

## Development

The project needs a stable Rust toolchain,
[cargo-nextest](https://nexte.st) and
[cargo-deny](https://embarkstudios.github.io/cargo-deny/). The commands and
conventions are in [CLAUDE.md](CLAUDE.md).

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
