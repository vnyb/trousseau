use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::{fmt, iter};

use crate::aead::{self, Body};
use crate::ciphertext::header;
use crate::fingerprint;
use crate::key::Subkey;
use crate::random::{self, RandomSourceFailed};
use crate::{
    Algorithm, Ciphertext, Context, DecryptError, EncryptError, Fingerprint, FingerprintAlgorithm,
    FingerprintUsage, Key, KeyId, KeyringError, ReencryptError, SecretBytes, SecretString,
};

/// Builds a [`Keyring`]. See [`Keyring::builder`].
#[derive(Debug)]
#[must_use]
pub struct KeyringBuilder {
    current: Key,
    secondary: Vec<Key>,
    algorithm: Algorithm,
    fingerprint_algorithm: FingerprintAlgorithm,
}

impl KeyringBuilder {
    /// Adds a key used only for data made under it: to decrypt it, or to find its
    /// fingerprints. The order of these keys has no effect.
    ///
    /// Such a key may be older than the current key, or newer: deploy a new key
    /// everywhere this way before making it the current one.
    pub fn secondary(mut self, key: Key) -> Self {
        self.secondary.push(key);
        self
    }

    /// Chooses the algorithm used to encrypt. Without this call, it is the default
    /// one, XChaCha20-Poly1305. Keep it unless you have to use AES.
    ///
    /// Choosing [`Algorithm::Xaes256Gcm`] does not provide FIPS 140 validation:
    /// this library is not a validated module.
    ///
    /// Choose a new algorithm only once every running instance can decrypt it.
    ///
    /// This choice does not restrict decryption, which always uses the algorithm that
    /// the ciphertext states: see [`Keyring::decrypt`].
    pub fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Chooses the algorithm used to compute the fingerprints to store. Without this
    /// call, it is the default one, HMAC-SHA-256. It is separate from the
    /// [algorithm used to encrypt](Self::algorithm).
    ///
    /// An algorithm is changed like a key. Choose a new one only once every running
    /// instance supports it and searches with [`Keyring::fingerprints`], which
    /// covers every supported algorithm. Then store each fingerprint again, as in
    /// the [steps to rotate keys](crate#rotating-keys).
    pub fn fingerprint_algorithm(mut self, algorithm: FingerprintAlgorithm) -> Self {
        self.fingerprint_algorithm = algorithm;
        self
    }

    /// Builds the keyring.
    ///
    /// # Errors
    ///
    /// [`KeyringError::DuplicateKey`] if the same key was given twice, as the
    /// current key or as a secondary one.
    pub fn build(self) -> Result<Keyring, KeyringError> {
        let current_id = self.current.id();
        let mut secondary = BTreeMap::new();
        for key in &self.secondary {
            let id = key.id();
            if id == current_id {
                return Err(KeyringError::DuplicateKey);
            }
            match secondary.entry(id) {
                Entry::Vacant(entry) => entry.insert(Subkeys::derive(key)),
                Entry::Occupied(_) => return Err(KeyringError::DuplicateKey),
            };
        }
        Ok(Keyring {
            current_id,
            current: Subkeys::derive(&self.current),
            secondary,
            algorithm: self.algorithm,
            fingerprint_algorithm: self.fingerprint_algorithm,
        })
    }
}

/// What is kept of a key: its subkey for each algorithm.
struct Subkeys {
    xchacha20_poly1305: Subkey,
    xaes_256_gcm: Subkey,
    hmac_sha_256: Subkey,
}

impl Subkeys {
    fn derive(key: &Key) -> Self {
        Self {
            xchacha20_poly1305: key.subkey(Algorithm::XChaCha20Poly1305),
            xaes_256_gcm: key.subkey(Algorithm::Xaes256Gcm),
            hmac_sha_256: key.fingerprint_subkey(FingerprintAlgorithm::HmacSha256),
        }
    }

    fn for_encryption(&self, algorithm: Algorithm) -> &Subkey {
        match algorithm {
            Algorithm::XChaCha20Poly1305 => &self.xchacha20_poly1305,
            Algorithm::Xaes256Gcm => &self.xaes_256_gcm,
        }
    }
}

/// One current key, for new data, and any number of secondary keys, for data made
/// under them.
///
/// A keyring can be shared between threads. It keeps only values derived from the
/// keys, and erases them from memory on drop.
pub struct Keyring {
    current_id: KeyId,
    current: Subkeys,
    secondary: BTreeMap<KeyId, Subkeys>,
    algorithm: Algorithm,
    fingerprint_algorithm: FingerprintAlgorithm,
}

impl Keyring {
    /// Starts building a keyring with its current key, the only one used to encrypt
    /// and to make the fingerprints to store.
    ///
    /// ```
    /// use trousseau::{Key, Keyring};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let (current, previous) = (Key::generate()?, Key::generate()?);
    /// let current_id = current.id();
    /// let keyring = Keyring::builder(current).secondary(previous).build()?;
    /// assert_eq!(keyring.current_key_id(), current_id);
    /// assert_eq!(keyring.key_ids().count(), 2);
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder(current: Key) -> KeyringBuilder {
        KeyringBuilder {
            current,
            secondary: Vec::new(),
            algorithm: Algorithm::default(),
            fingerprint_algorithm: FingerprintAlgorithm::default(),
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
    ///   algorithm can safely encrypt: about 256 GiB for XChaCha20-Poly1305, and
    ///   64 GiB for XAES-256-GCM. On a 32-bit target, also if the ciphertext would be
    ///   1 GiB or more.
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
        let subkey = self.current.for_encryption(self.algorithm);
        let bytes = aead::encrypt(
            self.algorithm,
            subkey,
            &header,
            context,
            plaintext,
            fill_nonce,
        )?;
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
    /// # Accepting only some algorithms
    ///
    /// A keyring decrypts every supported [`Algorithm`], whichever one it uses to
    /// encrypt, and this cannot be restricted. The ciphertext states its algorithm, so
    /// an attacker who can write to the storage can choose it. If you accept only some
    /// algorithms, read [`Ciphertext::algorithm`] before you decrypt or re-encrypt.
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
        let algorithm = ciphertext.algorithm()?;
        let (header, body) = ciphertext.split_header()?;
        let body = Body::parse(algorithm, body)?;
        let subkeys = self.subkeys(ciphertext.key_id()?)?;
        body.decrypt(subkeys.for_encryption(algorithm), header, context)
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
    /// key and the same context, with the algorithm of the keyring.
    ///
    /// The result is new even if the ciphertext already uses the current key.
    ///
    /// The ciphertext can use any supported algorithm. If you accept only some of
    /// them, read [`Ciphertext::algorithm`] first, as for [`decrypt`](Self::decrypt).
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
    /// let keyring = Keyring::builder(new).secondary(old).build()?;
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
    ///   [`encrypt`](Self::encrypt). A plaintext encrypted with another algorithm, or
    ///   on a 64-bit target, can be too long for the algorithm of the keyring, or for
    ///   a 32-bit target.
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

    /// Computes the fingerprint to **store** for bytes or a string, possibly empty.
    ///
    /// **Never search with it**, even if the keyring has a single key: such a search
    /// loses records at the next change of key or algorithm, without an error. Search
    /// with [`fingerprints`](Self::fingerprints).
    ///
    /// The fingerprint is made under the current key. The same value, usage, key and
    /// algorithm always give the same one, in every process.
    ///
    /// ```
    /// use trousseau::{FingerprintUsage, Key, Keyring};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let keyring = Keyring::builder(Key::generate()?).build()?;
    /// let usage = FingerprintUsage::new("account-by-email")?;
    /// // The application decides what counts as the same value.
    /// let email = " User@Example.com ".trim().to_lowercase();
    /// let stored: String = keyring.fingerprint(&email, &usage).to_text();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Before using it
    ///
    /// - **Never use a fingerprint to store a password.** It is fast to compute, so
    ///   whoever gets the key can test many guesses. Use a password hashing function.
    /// - Normalise the value first, always in the same way. Nothing is normalised,
    ///   trimmed or changed in case here: `A` and `a` have different fingerprints.
    /// - All empty values have the same fingerprint for a usage and a key. Leave the
    ///   fingerprint out if an absent value must not match another one.
    /// - Limit how often an untrusted party can have a fingerprint computed for a
    ///   value that they choose. If they see the result or its effect, they can test
    ///   guesses.
    /// - Limit the size of untrusted values. The library sets no limit of its own.
    ///   The value is read in place, without a copy of it.
    /// - A fingerprint reveals which values are equal, and how often each occurs. One
    ///   stored beside a ciphertext reveals this about its plaintext.
    ///
    /// # During a change of key or algorithm
    ///
    /// - Two fingerprints of the same value under different keys or algorithms
    ///   differ. A uniqueness constraint in a database therefore does not hold during
    ///   the change.
    /// - A fingerprint cannot be computed again without its value. Keep an old key
    ///   configured as long as stored fingerprints depend on it.
    /// - Replace a stored fingerprint only if its record has not changed since it was
    ///   read. Otherwise, the record could no longer be found.
    /// - Replacing a compromised key does not protect the copies of fingerprints made
    ///   under it: their values can still be guessed offline.
    ///
    /// The [steps to rotate keys](crate#rotating-keys) give the order to follow.
    ///
    /// The library erases its own copies of the value, not the original: the caller
    /// is responsible for erasing it.
    #[must_use]
    pub fn fingerprint(
        &self,
        value: &(impl AsRef<[u8]> + ?Sized),
        usage: &FingerprintUsage,
    ) -> Fingerprint {
        compute_fingerprint(
            self.fingerprint_algorithm,
            self.current_id,
            &self.current,
            usage,
            value.as_ref(),
        )
    }

    /// Computes the fingerprints to **search for**: those of a value under every key
    /// of the keyring and with every supported algorithm, in no particular order.
    ///
    /// **Never store one of these**: store that of
    /// [`fingerprint`](Self::fingerprint). Always search with all of them, even if
    /// the keyring has a single key. A record stored before a change of key or
    /// algorithm is then found, and so is one stored by an instance that already uses
    /// a newer one.
    ///
    /// Do not expect a given number of fingerprints: a release can support another
    /// algorithm.
    ///
    /// ```
    /// use std::collections::HashMap;
    /// use trousseau::{Ciphertext, Context, FingerprintUsage, Key, Keyring};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let (old, new) = (Key::generate()?, Key::generate()?);
    /// # let email = "user@example.com";
    /// # let copy = Key::from_text(old.to_text().expose())?;
    /// let usage = FingerprintUsage::new("account-by-email")?;
    /// // From each stored fingerprint to the record ID and the encrypted email.
    /// let mut accounts: HashMap<String, (&str, String)> = HashMap::new();
    ///
    /// // Store.
    /// # let keyring = Keyring::builder(copy).build()?;
    /// let context = Context::for_record("email", "user-42")?;
    /// let encrypted = keyring.encrypt(email, &context)?.to_text();
    /// let fingerprint = keyring.fingerprint(email, &usage).to_text();
    /// accounts.insert(fingerprint, ("user-42", encrypted));
    ///
    /// // Search, here after a change of key.
    /// let keyring = Keyring::builder(new).secondary(old).build()?;
    /// let mut found = Vec::new();
    /// for fingerprint in keyring.fingerprints(email, &usage) {
    ///     let Some((id, encrypted)) = accounts.get(&fingerprint.to_text()) else {
    ///         continue;
    ///     };
    ///     // Check that the fingerprint belongs to this record.
    ///     let context = Context::for_record("email", id)?;
    ///     let stored = keyring.decrypt_string(&Ciphertext::from_text(encrypted)?, &context)?;
    ///     if stored.expose() == email {
    ///         found.push(*id);
    ///     }
    /// }
    /// assert_eq!(found, ["user-42"]);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Using the result of the search
    ///
    /// - **Check each record found**, as above. Fingerprints are not bound to their
    ///   record, so an attacker who can write to the storage can copy or move them.
    ///   Decrypt the value that the record stores, with a context that contains the
    ///   identifier of that record, and compare it with the value searched for.
    /// - A counter or a limit has to add up what is stored under all these
    ///   fingerprints. Otherwise, a change of key or algorithm splits or resets it.
    /// - A search in a database or a key-value store does not take a constant time,
    ///   unlike a comparison of two [`Fingerprint`]s.
    ///
    /// Normalise the value in the same way as before storing. The limits on untrusted
    /// values and on how often they are tried are those of
    /// [`fingerprint`](Self::fingerprint).
    #[must_use]
    pub fn fingerprints(
        &self,
        value: &(impl AsRef<[u8]> + ?Sized),
        usage: &FingerprintUsage,
    ) -> Vec<Fingerprint> {
        let value = value.as_ref();
        let secondary = self.secondary.iter().map(|(id, subkeys)| (*id, subkeys));
        let mut fingerprints = Vec::new();
        for (id, subkeys) in iter::once((self.current_id, &self.current)).chain(secondary) {
            for algorithm in FingerprintAlgorithm::ALL {
                fingerprints.push(compute_fingerprint(algorithm, id, subkeys, usage, value));
            }
        }
        fingerprints
    }

    /// Returns the ID of the current key.
    #[must_use]
    pub fn current_key_id(&self) -> KeyId {
        self.current_id
    }

    /// Returns the IDs of all the keys, including the current one, in no
    /// particular order.
    pub fn key_ids(&self) -> impl Iterator<Item = KeyId> {
        iter::once(self.current_id).chain(self.secondary.keys().copied())
    }

    fn subkeys(&self, id: KeyId) -> Result<&Subkeys, DecryptError> {
        if id == self.current_id {
            return Ok(&self.current);
        }
        self.secondary.get(&id).ok_or(DecryptError::UnknownKey(id))
    }
}

fn compute_fingerprint(
    algorithm: FingerprintAlgorithm,
    key_id: KeyId,
    subkeys: &Subkeys,
    usage: &FingerprintUsage,
    value: &[u8],
) -> Fingerprint {
    let subkey = match algorithm {
        FingerprintAlgorithm::HmacSha256 => &subkeys.hmac_sha_256,
    };
    fingerprint::compute(algorithm, key_id, subkey, usage, value)
}

/// Shows only the ID of the current key and the algorithms.
impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field("current_key_id", &self.current_id)
            .field("algorithm", &self.algorithm)
            .field("fingerprint_algorithm", &self.fingerprint_algorithm)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    const KEY_A: &str = "trousseau_key_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    fn keyring(key: &str, algorithm: Algorithm) -> Keyring {
        Keyring::builder(Key::from_text(key).unwrap())
            .algorithm(algorithm)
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
        for algorithm in Algorithm::ALL {
            let keyring = keyring(KEY_A, algorithm);
            let result = keyring.encrypt_with(b"text", &context, |_| Err(RandomSourceFailed));
            assert_eq!(result.unwrap_err(), EncryptError::RandomSource);
        }
    }

    // encryption#AC-3.3
    #[test]
    fn reencrypting_reports_a_failing_random_source() {
        let context = Context::for_usage("test").unwrap();
        for algorithm in Algorithm::ALL {
            let keyring = keyring(KEY_A, algorithm);
            let ciphertext = keyring.encrypt("text", &context).unwrap();
            let result = keyring.reencrypt_with(&ciphertext, &context, |_| Err(RandomSourceFailed));
            assert_eq!(
                result.unwrap_err(),
                ReencryptError::Encrypt(EncryptError::RandomSource)
            );
        }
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
        let mut tested = Vec::new();
        for vector in valid {
            let usage = vector["usage"].as_str().unwrap();
            let context = match vector["record"].as_str() {
                Some(record) => Context::for_record(usage, record),
                None => Context::for_usage(usage),
            }
            .unwrap();
            let plaintext = unhex(vector["plaintext"].as_str().unwrap());
            let nonce = unhex(vector["nonce"].as_str().unwrap());
            let expected = unhex(vector["bytes"].as_str().unwrap());
            let algorithm = Algorithm::from_id(expected[1]).unwrap();
            tested.push(algorithm);

            let ciphertext = keyring(key_text(&vector["key"]), algorithm)
                .encrypt_with(&plaintext, &context, |bytes| {
                    bytes.copy_from_slice(&nonce);
                    Ok(())
                })
                .unwrap();

            let id = &vector["id"];
            assert_eq!(ciphertext.as_bytes(), expected, "{id}");
            assert_eq!(
                ciphertext.to_text(),
                vector["text"].as_str().unwrap(),
                "{id}"
            );
        }
        assert!(Algorithm::ALL.iter().all(|item| tested.contains(item)));
    }
}
