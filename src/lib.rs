//! Encrypts secrets before an application stores them, and decrypts them when it
//! reads them back. Also computes keyed fingerprints, which recognise a value
//! without storing it.
//!
//! - A [`Keyring`] encrypts with one current key, and decrypts with several. This
//!   is what makes key rotation possible.
//! - A [`Context`] binds a ciphertext to its use. A ciphertext made for one use or
//!   one record cannot be decrypted for another.
//! - A [`Fingerprint`] finds a record by a value that is stored only encrypted, or
//!   counts events by a value that is not stored at all.
//! - The only cryptographic choices are the [`Algorithm`] and the
//!   [`FingerprintAlgorithm`], and each has a safe default.
//!
//! # Example
//!
//! ```
//! use trousseau::{Ciphertext, Context, Key, Keyring};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let (current, previous) = (Key::generate()?.to_text(), Key::generate()?.to_text());
//! # let (current, previous) = (current.expose(), previous.expose());
//! let keyring = Keyring::builder(Key::from_text(current)?)
//!     .secondary(Key::from_text(previous)?)
//!     .build()?;
//! let context = Context::for_record("api-token", "user-42")?;
//!
//! let stored: String = keyring.encrypt("not a real secret", &context)?.to_text();
//!
//! let ciphertext = Ciphertext::from_text(&stored)?;
//! let secret = keyring.decrypt_string(&ciphertext, &context)?;
//! assert_eq!(secret.expose(), "not a real secret");
//! # Ok(())
//! # }
//! ```
//!
//! # Fingerprints
//!
//! - **Store** the result of [`Keyring::fingerprint`], made under the current key.
//! - **Search** with all the results of [`Keyring::fingerprints`], made under every
//!   key, even with a single key. A search with `fingerprint` loses records at the
//!   next rotation, without an error.
//!
//! ```
//! use trousseau::{Fingerprint, FingerprintUsage, Key, Keyring};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let keyring = Keyring::builder(Key::generate()?).build()?;
//! let usage = FingerprintUsage::new("account-by-email")?;
//! let stored: String = keyring.fingerprint("user@example.com", &usage).to_text();
//!
//! // Compare fingerprints, not their texts: only the former takes a constant time.
//! let searched = keyring.fingerprints("user@example.com", &usage);
//! assert!(searched.contains(&Fingerprint::from_text(&stored)?));
//! # Ok(())
//! # }
//! ```
//!
//! Read the documentation of these two functions before using them. In particular,
//! **never use a fingerprint to store a password**, normalise values first, and
//! check each record that a search finds.
//!
//! # Rotating keys
//!
//! 1. If the application stores fingerprints, first make every instance search with
//!    [`Keyring::fingerprints`].
//! 2. Deploy the new key everywhere with [`KeyringBuilder::secondary`].
//! 3. Make it the current key everywhere, and keep the old one as a secondary key.
//! 4. Replace each stored ciphertext with the result of [`Keyring::reencrypt`], and
//!    each stored fingerprint with that of [`Keyring::fingerprint`] for the same
//!    value. [`Ciphertext::key_id`] and [`Fingerprint::key_id`] tell which ones
//!    still use the old key. Replace only what has not changed since it was read.
//! 5. Check that every ciphertext decrypts with a keyring that does not have the old
//!    key, and that every fingerprint equals the one computed again from its value
//!    with that keyring. Then destroy the old key. The key ID alone does not prove
//!    it: it is not authenticated, so an attacker who can write to the storage can
//!    make a ciphertext or a fingerprint look already replaced.
//!
//! A fingerprint cannot be computed again without its value. Keep the old key as a
//! secondary key while stored fingerprints depend on it.
//!
//! This does not repair a key compromise: see [`Keyring::reencrypt`]. The values of
//! fingerprints copied before the rotation can still be guessed offline with the old
//! key.
//!
//! # Limits
//!
//! Plaintexts and ciphertexts are held entirely in memory. The library sets no
//! size limit of its own, so limit the size of untrusted data before passing it.
//!
//! The library does not protect against the replay of an older ciphertext under
//! the same context, nor against its deletion. It does not hide the length of the
//! plaintext, the format version, the algorithm or the key ID.
//!
//! The time that the library takes can reveal the length of a context, of a
//! fingerprint usage or of a value to fingerprint, but not their content. If the
//! length of a record identifier is sensitive, use identifiers of a fixed length.
//!
//! Fingerprints reveal which values are equal, for the same usage, key and
//! algorithm. They are not bound to their record.
//!
//! Keys, plaintexts and the values of fingerprints are erased from memory after
//! use, as a best effort: this does not cover CPU registers, swap or core dumps.
//! The caller erases the plaintexts, values and key texts that it passes.
//!
//! Erasing the stack takes 64 KiB of it. Call the library with at least 72 KiB of
//! stack still free, which is not the size of the whole stack of the thread. With
//! less, the stack overflows and the process aborts.
//!
//! Whoever builds the final application can replace the random source through the
//! build configuration of `getrandom` (`--cfg getrandom_backend`), which the
//! library cannot prevent.

mod aead;
mod algorithm;
mod ciphertext;
mod context;
mod error;
mod fingerprint;
mod key;
mod keyring;
mod random;
mod secret;

pub use algorithm::{Algorithm, FingerprintAlgorithm};
pub use ciphertext::Ciphertext;
pub use context::Context;
pub use error::{
    ContextError, DecryptError, EncryptError, FingerprintError, FingerprintUsageError, KeyError,
    KeyringError, ReencryptError,
};
pub use fingerprint::{Fingerprint, FingerprintUsage};
pub use key::{Key, KeyId};
pub use keyring::{Keyring, KeyringBuilder};
pub use secret::{SecretBytes, SecretString};

// Runs the examples of the README as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
