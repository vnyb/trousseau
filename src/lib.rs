//! Encrypts secrets before an application stores them, and decrypts them when it
//! reads them back.
//!
//! - A [`Keyring`] encrypts with one current key, and decrypts with several. This
//!   is what makes key rotation possible.
//! - A [`Context`] binds a ciphertext to its use. A ciphertext made for one use or
//!   one record cannot be decrypted for another.
//! - The only cryptographic choice is the [`Algorithm`], and it has a safe default.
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
//!     .decryption_only(Key::from_text(previous)?)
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
//! # Rotating keys
//!
//! 1. Deploy the new key everywhere with [`KeyringBuilder::decryption_only`].
//! 2. Make it the current key, and keep the old one for decryption only.
//! 3. Replace each stored ciphertext with the result of [`Keyring::reencrypt`].
//!    [`Ciphertext::key_id`] tells which ones still use the old key.
//! 4. Check that every ciphertext decrypts with a keyring that does not have the
//!    old key, then destroy the old key. The key ID alone does not prove it: it is
//!    not authenticated, so an attacker who can write to the storage can make a
//!    ciphertext look already replaced.
//!
//! This does not repair a key compromise: see [`Keyring::reencrypt`].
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
//! Keys and plaintexts are erased from memory after use, as a best effort: this
//! does not cover CPU registers, swap or core dumps. The caller erases the
//! plaintexts and key texts that it passes.
//!
//! Erasing the stack takes 64 KiB of it. Call the library with at least 72 KiB of
//! stack still free, which is not the size of the whole stack of the thread. With
//! less, the stack overflows and the process aborts.
//!
//! Whoever builds the final application can replace the random source through the
//! build configuration of `getrandom` (`--cfg getrandom_backend`), which the
//! library cannot prevent.

mod algorithm;
mod ciphertext;
mod context;
mod error;
mod key;
mod keyring;
mod random;
mod secret;
mod xchacha;

pub use algorithm::Algorithm;
pub use ciphertext::Ciphertext;
pub use context::Context;
pub use error::{ContextError, DecryptError, EncryptError, KeyError, KeyringError, ReencryptError};
pub use key::{Key, KeyId};
pub use keyring::{Keyring, KeyringBuilder};
pub use secret::{SecretBytes, SecretString};

// Runs the examples of the README as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
