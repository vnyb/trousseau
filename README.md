<img src="assets/logo/logo-banner.svg" alt="Trousseau logo" width="400">

# Trousseau

A Rust library that encrypts secrets before an application stores them, and
decrypts them when it reads them back.

> **Status: early.** The API can still change before version 1.0. Version 1 of
> the ciphertext format is final. The library has had no independent security
> audit.

## Goals

- **Hard to misuse**: the only cryptographic choice is the algorithm, and it has
  a safe default.
- **Key rotation**: one key encrypts, and several can decrypt.
- **Bound to a context**: a ciphertext made for one use or one record cannot be
  decrypted for another.
- **Stable format**: versioned and documented, so that other implementations can
  read it.

Trousseau does not store keys, derive them from passwords or hash passwords. The
[specifications](specs/README.md) give the full scope, the
[threat model](specs/crate-baseline/spec.md#4-threat-model) and the
requirements. The [ciphertext format](format.md) describes every byte, with test
vectors for other implementations.

## Installation

```sh
cargo add trousseau
```

## Example

```rust
use trousseau::{Ciphertext, Context, Key, Keyring};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Generate a key once, and keep its text form out of the storage that holds
    // the ciphertexts.
    let old_key = Key::generate()?.to_text();

    // Encrypt a secret for one use and one record, then store the text.
    let keyring = Keyring::builder(Key::from_text(old_key.expose())?).build()?;
    let context = Context::for_record("api-token", "user-42")?;
    let stored: String = keyring.encrypt("not a real secret", &context)?.to_text();

    // Read it back, with the same context.
    let ciphertext = Ciphertext::from_text(&stored)?;
    let secret = keyring.decrypt_string(&ciphertext, &context)?;
    assert_eq!(secret.expose(), "not a real secret");

    // Rotate: encrypt with a new key, and still decrypt with the old one.
    let new_key = Key::generate()?.to_text();
    let keyring = Keyring::builder(Key::from_text(new_key.expose())?)
        .decryption_only(Key::from_text(old_key.expose())?)
        .build()?;
    let renewed = keyring.reencrypt(&ciphertext, &context)?;
    assert_eq!(renewed.key_id()?, keyring.current_key_id());

    Ok(())
}
```

Before rotating keys on several running instances, read the steps in the
[crate documentation](https://docs.rs/trousseau).

## Development

The project needs a stable Rust toolchain,
[cargo-nextest](https://nexte.st) and
[cargo-deny](https://embarkstudios.github.io/cargo-deny/). The commands and
conventions are in [CLAUDE.md](CLAUDE.md).

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
