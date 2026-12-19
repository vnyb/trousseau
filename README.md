<img src="assets/logo/logo-banner.svg" alt="Trousseau logo" width="400">

# Trousseau

A Rust library that protects the sensitive values that your application stores,
such as API tokens or email addresses. It does two things:

- **Encryption**: store a secret so that only your application can read it back.
- **Fingerprints**: find a record by a sensitive value, without storing that
  value in the clear.

> **Status: early.** The API can still change before version 1.0. Version 1 of
> the ciphertext format and version 1 of the fingerprint format are final. The
> library has had no independent security audit.

## Why encrypt what you store?

Suppose that your application calls another service for its users, and keeps
their API tokens in a database. It needs the original tokens to make the calls,
so it cannot hash them as it would hash passwords.

If the tokens are stored as they are, anyone who gets a copy of the database can
use them. A lost backup, an SQL injection or a wrong access right is enough.

With Trousseau, the database holds only encrypted text. The key that decrypts it
stays elsewhere, for example in a secret manager. A copy of the database alone
no longer reveals the tokens.

<img src="assets/diagrams/encryption.svg" alt="The application gets its key from a secret manager. It encrypts an API token before storing it in the database, and decrypts it after reading it. An attacker with a copy of the database has no key and cannot read the token." width="840">

Encryption libraries already exist, but they leave you with decisions that are
easy to get wrong. Trousseau handles these:

- **Swapped values.** Someone who can write to the database could copy the
  encrypted token of Alice into the record of Bob, and Bob would then use it.
  You give each secret a *context*, such as "API token of user 42". Decryption
  fails in any other context.
- **Changing the key.** A key has to be replaced from time to time, but the
  stored data still needs the old one. A *keyring* encrypts with the new key and
  still decrypts with the old one, so you can replace the data little by little.
- **Cryptographic details.** The library chooses a safe algorithm, generates the
  random values that it needs, and detects any change to the encrypted text.

## Why use fingerprints?

Now suppose that you also encrypt email addresses. A user signs in, and you have
to find their account. This query cannot work:

```sql
SELECT * FROM accounts WHERE email = 'alice@example.com';
```

The column holds encrypted text. Encrypting the address again does not help
either, because the result is different each time. This is deliberate:
otherwise, the encrypted text would show which values are equal.

An ordinary hash, such as SHA-256, is always the same for the same address. But
anyone can compute it. An attacker with a copy of the database can hash millions
of known addresses and see which ones match.

A *fingerprint* is also always the same for the same value, but it takes your
key to compute it. You store it beside the encrypted address and search for it.
Without the key, an attacker cannot test their guesses.

<img src="assets/diagrams/fingerprints.svg" alt="At sign-up, the application stores the encrypted email address and its fingerprint. At sign-in, it computes the same fingerprint again and finds the record. An attacker without the key cannot compute a fingerprint to test a guess." width="840">

Fingerprints also let you count events by a value that you do not want to keep,
such as failed sign-ins by email address.

They have a cost: they show which records have the same value.

## Which one do I need?

| You want to | Use |
|---|---|
| Store a secret and read it back | Encryption |
| Find a record by a sensitive value | A fingerprint, beside the encrypted value |
| Count or compare values without keeping them | A fingerprint alone |
| Check a password | Neither: use a password hashing function, such as Argon2 |

## Installation

```sh
cargo add trousseau
```

The library needs Rust 1.88 or later. On Rust 1.88, Cargo can select a version
of the `aes` crate that needs Rust 1.89. If the build fails for this reason,
select an earlier one:

```sh
cargo update -p aes --precise 0.9.2
```

## Encrypt a secret

```rust
use trousseau::{Ciphertext, Context, Key, Keyring};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Do this once. Keep the text of the key away from the database, for
    // example in a secret manager.
    let key_text = Key::generate()?.to_text();

    // When the application starts, load the key.
    let keyring = Keyring::builder(Key::from_text(key_text.expose())?).build()?;

    // Say what the secret is for, and which record it belongs to.
    let context = Context::for_record("api-token", "user-42")?;

    // Encrypt it, and store the text in the database.
    let stored: String = keyring.encrypt("not a real secret", &context)?.to_text();

    // Later, read it back with the same context.
    let secret = keyring.decrypt_string(&Ciphertext::from_text(&stored)?, &context)?;
    assert_eq!(secret.expose(), "not a real secret");

    // With the context of another user, it fails.
    let other = Context::for_record("api-token", "user-43")?;
    assert!(keyring.decrypt(&Ciphertext::from_text(&stored)?, &other).is_err());

    Ok(())
}
```

## Find a record by a sensitive value

```rust
use trousseau::{Ciphertext, Context, Fingerprint, FingerprintUsage, Key, Keyring};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keyring = Keyring::builder(Key::generate()?).build()?;
    let usage = FingerprintUsage::new("account-by-email")?;

    // When the account is created, store these two texts in its record.
    let context = Context::for_record("email", "user-42")?;
    let encrypted = keyring.encrypt("alice@example.com", &context)?.to_text();
    let fingerprint = keyring.fingerprint("alice@example.com", &usage).to_text();

    // When the user signs in, search for all of these. There is at least one for
    // each key of the keyring. In SQL: WHERE email_fingerprint IN (...)
    // In Rust, compare fingerprints, not their texts: it takes a constant time.
    let searched = keyring.fingerprints("alice@example.com", &usage);
    assert!(searched.contains(&Fingerprint::from_text(&fingerprint)?));

    // Then check the record found: decrypt its address and compare. Someone who
    // can write to the database could have copied the fingerprint of another user.
    let email = keyring.decrypt_string(&Ciphertext::from_text(&encrypted)?, &context)?;
    assert_eq!(email.expose(), "alice@example.com");

    Ok(())
}
```

`Alice@example.com` and `alice@example.com` have different fingerprints. Put
values in a single form, such as lower case, before you compute them. Read the
documentation of `Keyring::fingerprint` and `Keyring::fingerprints` before using
them: it lists the other precautions.

## Change the key

```rust
use trousseau::{Context, Key, Keyring};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let old_key = Key::generate()?.to_text();
    let context = Context::for_record("api-token", "user-42")?;
    let keyring = Keyring::builder(Key::from_text(old_key.expose())?).build()?;
    let ciphertext = keyring.encrypt("not a real secret", &context)?;

    // The new key encrypts. The old one only decrypts what it encrypted before.
    let new_key = Key::generate()?.to_text();
    let keyring = Keyring::builder(Key::from_text(new_key.expose())?)
        .secondary(Key::from_text(old_key.expose())?)
        .build()?;

    // Replace each stored text with this one, then remove the old key.
    let renewed = keyring.reencrypt(&ciphertext, &context)?;
    assert_eq!(renewed.key_id()?, keyring.current_key_id());

    Ok(())
}
```

If the application runs on several instances, or stores fingerprints, follow the
steps in the [crate documentation](https://docs.rs/trousseau). Their order
matters.

## Choose the algorithm

Secrets are encrypted with XChaCha20-Poly1305. Keep this default unless you have
to use AES. In that case, choose XAES-256-GCM:

```rust
use trousseau::{Algorithm, Context, Key, Keyring};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keyring = Keyring::builder(Key::generate()?)
        .algorithm(Algorithm::Xaes256Gcm)
        .build()?;
    let context = Context::for_record("api-token", "user-42")?;
    let ciphertext = keyring.encrypt("not a real secret", &context)?;
    assert_eq!(ciphertext.algorithm()?, Algorithm::Xaes256Gcm);

    Ok(())
}
```

This does not provide FIPS 140 validation. A keyring decrypts both algorithms,
whichever one it uses to encrypt. If the application runs on several instances,
choose the new algorithm only once all of them can decrypt it.

## What it does not do

- **Keep your keys.** Anyone who has a key can read the data. Losing a key means
  losing the data that it encrypted.
- **Protect a compromised application.** The application has the key in memory.
- **Hide everything.** Encrypted text shows the length of the secret and which
  key encrypted it.
- **Detect old data.** Someone who can write to the database can put back an
  earlier encrypted text of the same record, or delete it.

The [threat model](specs/crate-baseline/spec.md#4-threat-model) gives the full
list.

## Going further

- The [specifications](specs/README.md) give the requirements and the reasons
  for the design.
- The [format](format.md) describes every byte, with test vectors, so that other
  languages can read the same data.

## Development

The project needs a stable Rust toolchain, [cargo-nextest](https://nexte.st) and
[cargo-deny](https://embarkstudios.github.io/cargo-deny/). The commands and
conventions are in [CLAUDE.md](CLAUDE.md).

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
