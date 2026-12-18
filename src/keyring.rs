use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::{fmt, iter};

use crate::ciphertext::header;
use crate::key::Subkey;
use crate::random::{self, RandomSourceFailed};
use crate::xchacha;
use crate::{
    Algorithm, Ciphertext, Context, DecryptError, EncryptError, Key, KeyId, KeyringError,
    ReencryptError, SecretBytes, SecretString,
};

/// Builds a [`Keyring`]. See [`Keyring::builder`].
#[derive(Debug)]
#[must_use]
pub struct KeyringBuilder {
    current: Key,
    decryption_only: Vec<Key>,
    algorithm: Algorithm,
}

impl KeyringBuilder {
    /// Adds a key used only to decrypt. The order of these keys has no effect.
    ///
    /// Such a key may be older than the current key, or newer: deploy a new key
    /// everywhere this way before making it the current one.
    pub fn decryption_only(mut self, key: Key) -> Self {
        self.decryption_only.push(key);
        self
    }

    /// Chooses the algorithm used to encrypt. Without this call, it is the default
    /// one, XChaCha20-Poly1305.
    ///
    /// Choose a new algorithm only once every running instance can decrypt it.
    /// Decryption always uses the algorithm that the ciphertext states.
    pub fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Builds the keyring.
    ///
    /// # Errors
    ///
    /// [`KeyringError::DuplicateKey`] if the same key was given twice, as the
    /// current key or for decryption only.
    pub fn build(self) -> Result<Keyring, KeyringError> {
        let current_id = self.current.id();
        let mut decryption_only = BTreeMap::new();
        for key in &self.decryption_only {
            let id = key.id();
            if id == current_id {
                return Err(KeyringError::DuplicateKey);
            }
            match decryption_only.entry(id) {
                Entry::Vacant(entry) => entry.insert(key.subkey(Algorithm::XChaCha20Poly1305)),
                Entry::Occupied(_) => return Err(KeyringError::DuplicateKey),
            };
        }
        Ok(Keyring {
            current_id,
            current: self.current.subkey(Algorithm::XChaCha20Poly1305),
            decryption_only,
            algorithm: self.algorithm,
        })
    }
}

/// One key to encrypt, and any number of keys to decrypt.
///
/// A keyring can be shared between threads. It keeps only values derived from the
/// keys, and erases them from memory on drop.
pub struct Keyring {
    current_id: KeyId,
    // Subkeys for XChaCha20-Poly1305, the only algorithm for now.
    current: Subkey,
    decryption_only: BTreeMap<KeyId, Subkey>,
    algorithm: Algorithm,
}

impl Keyring {
    /// Starts building a keyring with its current key, the only one used to
    /// encrypt.
    ///
    /// ```
    /// use trousseau::{Key, Keyring};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let (current, previous) = (Key::generate()?, Key::generate()?);
    /// let current_id = current.id();
    /// let keyring = Keyring::builder(current).decryption_only(previous).build()?;
    /// assert_eq!(keyring.current_key_id(), current_id);
    /// assert_eq!(keyring.key_ids().count(), 2);
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder(current: Key) -> KeyringBuilder {
        KeyringBuilder {
            current,
            decryption_only: Vec::new(),
            algorithm: Algorithm::default(),
        }
    }

    /// Encrypts bytes or a string, possibly empty, under the current key.
    ///
    /// The same `context` is needed to decrypt. Encrypting the same plaintext
    /// twice gives different ciphertexts.
    ///
    /// The plaintext and the ciphertext are held entirely in memory, and the
    /// library sets no size limit of its own. Limit the size of untrusted data
    /// before passing it.
    ///
    /// ```
    /// use trousseau::{Context, Key, Keyring};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let keyring = Keyring::builder(Key::generate()?).build()?;
    /// let context = Context::for_record("api-token", "user-42")?;
    /// let stored: String = keyring.encrypt("not a real secret", &context)?.to_text();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Erasing the plaintext
    ///
    /// The library erases its own copies of the plaintext, not the original: the
    /// caller is responsible for erasing it. Keep it in a type that erases itself on
    /// drop. A reference to a temporary `String` compiles, but nothing erases it.
    ///
    /// An owned `String` or `Vec<u8>` does not compile:
    ///
    /// ```compile_fail,E0308
    /// # use trousseau::{Context, EncryptError, Keyring};
    /// # fn f(keyring: &Keyring, context: &Context) -> Result<(), EncryptError> {
    /// keyring.encrypt(String::from("not a real secret"), context)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// ```compile_fail,E0308
    /// # use trousseau::{Context, EncryptError, Keyring};
    /// # fn f(keyring: &Keyring, context: &Context) -> Result<(), EncryptError> {
    /// keyring.encrypt(vec![1u8, 2, 3], context)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`EncryptError::PlaintextTooLong`] if the plaintext is longer than the
    ///   algorithm can safely encrypt, about 256 GiB for XChaCha20-Poly1305. On a
    ///   32-bit target, also if the ciphertext would be 1 GiB or more.
    /// - [`EncryptError::RandomSource`] if the random source fails.
    pub fn encrypt(
        &self,
        plaintext: &(impl AsRef<[u8]> + ?Sized),
        context: &Context,
    ) -> Result<Ciphertext, EncryptError> {
        self.encrypt_with(plaintext.as_ref(), context, random::fill)
    }

    fn encrypt_with(
        &self,
        plaintext: &[u8],
        context: &Context,
        fill_nonce: impl FnOnce(&mut [u8]) -> Result<(), RandomSourceFailed>,
    ) -> Result<Ciphertext, EncryptError> {
        let header = header(self.algorithm, self.current_id);
        let bytes = match self.algorithm {
            Algorithm::XChaCha20Poly1305 => {
                xchacha::encrypt(&self.current, &header, context, plaintext, fill_nonce)?
            }
        };
        Ok(Ciphertext::from_encryption(self.algorithm, bytes))
    }

    /// Decrypts a ciphertext made under any key of the keyring, with the same
    /// context.
    ///
    /// The plaintext and the ciphertext are held entirely in memory. Limit the
    /// size of untrusted data before passing it.
    ///
    /// ```
    /// use trousseau::{Context, DecryptError, Key, Keyring};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let keyring = Keyring::builder(Key::generate()?).build()?;
    /// let context = Context::for_record("session-key", "user-42")?;
    /// let ciphertext = keyring.encrypt(&[1, 2, 3], &context)?;
    /// assert_eq!(keyring.decrypt(&ciphertext, &context)?.expose(), [1, 2, 3]);
    ///
    /// let other = Context::for_record("session-key", "user-43")?;
    /// let error = keyring.decrypt(&ciphertext, &other).unwrap_err();
    /// assert_eq!(error, DecryptError::Authentication);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Any [`DecryptError`] except [`DecryptError::InvalidText`].
    ///
    /// An unsupported version, an unsupported algorithm or an unknown key may be
    /// temporary during a deployment. But an attacker who can write to the storage
    /// can also cause these errors, because they come from data that is not yet
    /// authenticated. **Limit the number of retries.**
    pub fn decrypt(
        &self,
        ciphertext: &Ciphertext,
        context: &Context,
    ) -> Result<SecretBytes, DecryptError> {
        // The order of these steps decides which error is reported.
        match ciphertext.algorithm()? {
            Algorithm::XChaCha20Poly1305 => {
                let (header, body) = ciphertext.split_header()?;
                let body = xchacha::Body::parse(body)?;
                let subkey = self.subkey(ciphertext.key_id()?)?;
                body.decrypt(subkey, header, context)
            }
        }
    }

    /// Decrypts a ciphertext like [`decrypt`](Self::decrypt), and returns the
    /// plaintext as a string.
    ///
    /// ```
    /// use trousseau::{Ciphertext, Context, Key, Keyring};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let keyring = Keyring::builder(Key::generate()?).build()?;
    /// # let context = Context::for_record("api-token", "user-42")?;
    /// # let stored = keyring.encrypt("not a real secret", &context)?.to_text();
    /// let ciphertext = Ciphertext::from_text(&stored)?;
    /// let secret = keyring.decrypt_string(&ciphertext, &context)?;
    /// assert_eq!(secret.expose(), "not a real secret");
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`decrypt`](Self::decrypt), with the same advice on retries, and
    /// [`DecryptError::InvalidText`] if the plaintext is not valid UTF-8.
    pub fn decrypt_string(
        &self,
        ciphertext: &Ciphertext,
        context: &Context,
    ) -> Result<SecretString, DecryptError> {
        self.decrypt(ciphertext, context)?
            .into_string()
            .map_err(|_erased_on_drop| DecryptError::InvalidText)
    }

    /// Turns a ciphertext into a new one of the same plaintext, under the current
    /// key and the same context.
    ///
    /// The result is new even if the ciphertext already uses the current key.
    ///
    /// # Replace only what has not changed
    ///
    /// Replace the stored ciphertext only if it is still the one that was read, for
    /// example with `UPDATE … WHERE id = ? AND secret = ?`. Otherwise, a newer
    /// secret written in the meantime could be lost.
    ///
    /// # A key compromise is not repaired
    ///
    /// Re-encryption does not repair the compromise of a key. A ciphertext forged
    /// under the compromised key becomes valid under the current key, and copies
    /// made earlier stay readable with the old key. Change the secrets themselves.
    ///
    /// ```
    /// use trousseau::{Context, Key, Keyring};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let (old, new) = (Key::generate()?, Key::generate()?);
    /// # let context = Context::for_record("api-token", "user-42")?;
    /// # let copy = Key::from_text(old.to_text().expose())?;
    /// # let ciphertext = Keyring::builder(copy).build()?.encrypt("not a real secret", &context)?;
    /// let keyring = Keyring::builder(new).decryption_only(old).build()?;
    /// if ciphertext.key_id()? != keyring.current_key_id() {
    ///     let renewed = keyring.reencrypt(&ciphertext, &context)?;
    ///     assert_eq!(renewed.key_id()?, keyring.current_key_id());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`ReencryptError::Decrypt`] with the errors of
    ///   [`decrypt`](Self::decrypt), and the same advice on retries.
    /// - [`ReencryptError::Encrypt`] with the errors of
    ///   [`encrypt`](Self::encrypt), which has a lower limit on 32-bit targets.
    pub fn reencrypt(
        &self,
        ciphertext: &Ciphertext,
        context: &Context,
    ) -> Result<Ciphertext, ReencryptError> {
        self.reencrypt_with(ciphertext, context, random::fill)
    }

    fn reencrypt_with(
        &self,
        ciphertext: &Ciphertext,
        context: &Context,
        fill_nonce: impl FnOnce(&mut [u8]) -> Result<(), RandomSourceFailed>,
    ) -> Result<Ciphertext, ReencryptError> {
        let plaintext = self
            .decrypt(ciphertext, context)
            .map_err(ReencryptError::Decrypt)?;
        self.encrypt_with(plaintext.expose(), context, fill_nonce)
            .map_err(ReencryptError::Encrypt)
    }

    /// Returns the ID of the current key.
    #[must_use]
    pub fn current_key_id(&self) -> KeyId {
        self.current_id
    }

    /// Returns the IDs of all the keys, including the current one, in no
    /// particular order.
    pub fn key_ids(&self) -> impl Iterator<Item = KeyId> {
        iter::once(self.current_id).chain(self.decryption_only.keys().copied())
    }

    fn subkey(&self, id: KeyId) -> Result<&Subkey, DecryptError> {
        if id == self.current_id {
            return Ok(&self.current);
        }
        self.decryption_only
            .get(&id)
            .ok_or(DecryptError::UnknownKey(id))
    }
}

/// Shows only the ID of the current key and the algorithm.
impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field("current_key_id", &self.current_id)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    const KEY_A: &str = "trousseau_key_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    fn keyring(key: &str) -> Keyring {
        Keyring::builder(Key::from_text(key).unwrap())
            .build()
            .unwrap()
    }

    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|digits| u8::from_str_radix(str::from_utf8(digits).unwrap(), 16).unwrap())
            .collect()
    }

    // encryption#AC-3.3
    #[test]
    fn encrypting_reports_a_failing_random_source() {
        let context = Context::for_usage("test").unwrap();
        let result = keyring(KEY_A).encrypt_with(b"text", &context, |_| Err(RandomSourceFailed));
        assert_eq!(result.unwrap_err(), EncryptError::RandomSource);
    }

    // encryption#AC-3.3
    #[test]
    fn reencrypting_reports_a_failing_random_source() {
        let keyring = keyring(KEY_A);
        let context = Context::for_usage("test").unwrap();
        let ciphertext = keyring.encrypt("text", &context).unwrap();
        let result = keyring.reencrypt_with(&ciphertext, &context, |_| Err(RandomSourceFailed));
        assert_eq!(
            result.unwrap_err(),
            ReencryptError::Encrypt(EncryptError::RandomSource)
        );
    }

    // encryption#FR-3 and encryption#FR-9: with the nonce of a vector, encryption
    // gives its ciphertext.
    #[test]
    fn encryption_matches_the_vectors() {
        let vectors: Value = serde_json::from_str(include_str!("../test-vectors/v1.json")).unwrap();
        let key_text = |name: &Value| {
            let keys = vectors["keys"].as_array().unwrap();
            let key = keys.iter().find(|key| key["name"] == *name).unwrap();
            key["text"].as_str().unwrap()
        };
        let valid = vectors["valid"].as_array().unwrap();
        assert!(!valid.is_empty());
        for vector in valid {
            let usage = vector["usage"].as_str().unwrap();
            let context = match vector["record"].as_str() {
                Some(record) => Context::for_record(usage, record),
                None => Context::for_usage(usage),
            }
            .unwrap();
            let plaintext = unhex(vector["plaintext"].as_str().unwrap());
            let nonce = unhex(vector["nonce"].as_str().unwrap());

            let ciphertext = keyring(key_text(&vector["key"]))
                .encrypt_with(&plaintext, &context, |bytes| {
                    bytes.copy_from_slice(&nonce);
                    Ok(())
                })
                .unwrap();

            let id = &vector["id"];
            let expected = unhex(vector["bytes"].as_str().unwrap());
            assert_eq!(ciphertext.as_bytes(), expected, "{id}");
            assert_eq!(
                ciphertext.to_text(),
                vector["text"].as_str().unwrap(),
                "{id}"
            );
        }
    }
}
