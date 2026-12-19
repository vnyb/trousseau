use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroizing, zeroize_stack};

use crate::random::{self, RandomSourceFailed};
use crate::secret::ERASED_STACK_LEN;
use crate::{Algorithm, FingerprintAlgorithm, KeyError, SecretString};

const KEY_LEN: usize = 32;
const KEY_ID_LEN: usize = 16;
const TEXT_PREFIX: &str = "trousseau_key_";
const TEXT_LEN: usize = 57;
const KEY_ID_INFO: &[u8] = b"trousseau/key-id";

/// 32 secret bytes, erased on drop.
///
/// They are boxed because moving a value leaves a copy behind, which would not be
/// erased. Moving the box only copies a pointer.
type SecretArray = Box<Zeroizing<[u8; KEY_LEN]>>;

fn zeroed() -> SecretArray {
    Box::new(Zeroizing::new([0; KEY_LEN]))
}

/// A 256-bit key.
///
/// It is erased from memory on drop, and its debug output does not show it. There
/// is no way to build a key from raw bytes: generate it with
/// [`generate`](Self::generate), so that it is uniformly random.
pub struct Key(SecretArray);

impl Key {
    /// Generates a key from the operating system's random source.
    ///
    /// ```
    /// use trousseau::Key;
    ///
    /// # fn main() -> Result<(), trousseau::KeyError> {
    /// let key = Key::generate()?;
    /// let text = key.to_text();
    /// // Store `text.expose()` where the application keeps its secrets.
    /// assert_eq!(Key::from_text(text.expose())?.id(), key.id());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`KeyError::RandomSource`] if the random source fails.
    pub fn generate() -> Result<Self, KeyError> {
        Self::generate_with(random::fill)
    }

    fn generate_with(
        fill: impl FnOnce(&mut [u8]) -> Result<(), RandomSourceFailed>,
    ) -> Result<Self, KeyError> {
        let result = Self::generate_on_stack(fill);
        zeroize_stack::<ERASED_STACK_LEN>();
        result
    }

    #[inline(never)]
    fn generate_on_stack(
        fill: impl FnOnce(&mut [u8]) -> Result<(), RandomSourceFailed>,
    ) -> Result<Self, KeyError> {
        let mut bytes = zeroed();
        fill(bytes.as_mut_slice()).map_err(|_| KeyError::RandomSource)?;
        Ok(Self(bytes))
    }

    /// Reads a key from its text form, `trousseau_key_` followed by 43
    /// characters.
    ///
    /// The text form has no checksum, so a mistyped key can be read as another
    /// key. After copying a key, compare the [key IDs](Self::id) of the original
    /// and of the copy.
    ///
    /// The caller owns `text`, and is responsible for erasing it.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] if the text is not exactly the text form of a key.
    pub fn from_text(text: &str) -> Result<Self, KeyError> {
        let result = Self::decode_on_stack(text);
        zeroize_stack::<ERASED_STACK_LEN>();
        result
    }

    #[inline(never)]
    fn decode_on_stack(text: &str) -> Result<Self, KeyError> {
        let encoded = text.strip_prefix(TEXT_PREFIX).ok_or(KeyError::Malformed)?;
        let mut bytes = zeroed();
        // Runs in constant time, and refuses padding and non-zero unused bits.
        let decoded = Base64UrlUnpadded::decode(encoded, bytes.as_mut_slice())
            .map_err(|_| KeyError::Malformed)?;
        if decoded.len() != KEY_LEN {
            return Err(KeyError::Malformed);
        }
        Ok(Self(bytes))
    }

    /// Writes the key in its text form, which [`from_text`](Self::from_text)
    /// reads.
    #[must_use]
    pub fn to_text(&self) -> SecretString {
        let text = self.encode_on_stack();
        zeroize_stack::<ERASED_STACK_LEN>();
        text
    }

    #[inline(never)]
    fn encode_on_stack(&self) -> SecretString {
        let mut text = text_buffer();
        text.push_str(TEXT_PREFIX);
        text.push_str(&self.encoded());
        SecretString::new(text)
    }

    /// The text form without its prefix. Runs in constant time.
    fn encoded(&self) -> Zeroizing<String> {
        Zeroizing::new(Base64UrlUnpadded::encode_string(self.0.as_slice()))
    }

    /// Derives the public identifier of the key. It reveals nothing usable about
    /// the key.
    #[must_use]
    pub fn id(&self) -> KeyId {
        let mut id = [0; KEY_ID_LEN];
        self.derive(KEY_ID_INFO, &mut id);
        KeyId(id)
    }

    pub(crate) fn subkey(&self, algorithm: Algorithm) -> Subkey {
        self.derive_subkey(algorithm.subkey_info())
    }

    pub(crate) fn fingerprint_subkey(&self, algorithm: FingerprintAlgorithm) -> Subkey {
        self.derive_subkey(algorithm.subkey_info())
    }

    fn derive_subkey(&self, info: &[u8]) -> Subkey {
        let mut bytes = zeroed();
        self.derive(info, bytes.as_mut_slice());
        Subkey(bytes)
    }

    /// HKDF-SHA-256, extract then expand, without a salt.
    ///
    /// The hash states are erased on drop. `hkdf` and `hmac` also leave copies of
    /// the extracted key and of the output on the stack, which is erased here.
    fn derive(&self, info: &[u8], output: &mut [u8]) {
        self.derive_on_stack(info, output);
        zeroize_stack::<ERASED_STACK_LEN>();
    }

    #[inline(never)]
    #[expect(
        clippy::expect_used,
        reason = "the output length is constant, and continuing with an underived key would be worse"
    )]
    fn derive_on_stack(&self, info: &[u8], output: &mut [u8]) {
        Hkdf::<Sha256>::new(None, self.0.as_slice())
            .expand(info, output)
            .expect("16 and 32 bytes are valid HKDF-SHA-256 output lengths");
    }
}

/// Holds the text form of a key without a reallocation, which would leave a copy.
fn text_buffer() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(TEXT_LEN))
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").finish_non_exhaustive()
    }
}

/// What an algorithm uses in place of the key. Erased on drop.
pub(crate) struct Subkey(SecretArray);

impl Subkey {
    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// The public identifier of a key, derived from it.
///
/// It is displayed as 32 lowercase hexadecimal digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId([u8; KEY_ID_LEN]);

impl KeyId {
    pub(crate) fn new(bytes: [u8; KEY_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the 16 bytes of the identifier.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use chacha20poly1305::XChaCha20Poly1305;
    use serde_json::Value;
    use xaes_256_gcm::Xaes256Gcm;
    use zeroize::ZeroizeOnDrop;

    use super::*;

    // keyring#AC-1.3
    #[test]
    fn generating_a_key_reports_a_failing_random_source() {
        let result = Key::generate_with(|_| Err(RandomSourceFailed));
        assert_eq!(result.unwrap_err(), KeyError::RandomSource);
    }

    #[test]
    fn a_generated_key_is_what_the_random_source_gave() {
        let key = Key::generate_with(|bytes| {
            assert_eq!(bytes.len(), KEY_LEN);
            bytes.fill(0x42);
            Ok(())
        })
        .unwrap();
        assert_eq!(key.0.as_slice(), [0x42; KEY_LEN]);
    }

    // encryption#AC-11.4
    #[test]
    fn derived_values_match_the_vectors() {
        let vectors: Value = serde_json::from_str(include_str!("../test-vectors/v1.json")).unwrap();
        let keys = vectors["keys"].as_array().unwrap();
        assert!(!keys.is_empty());
        for vector in keys {
            let key = Key::from_text(vector["text"].as_str().unwrap()).unwrap();
            assert_eq!(hex(key.0.as_slice()), vector["key"].as_str().unwrap());
            assert_eq!(key.to_text().expose(), vector["text"].as_str().unwrap());
            assert_eq!(key.id().to_string(), vector["key_id"].as_str().unwrap());

            let subkeys = vector["subkeys"].as_object().unwrap();
            assert_eq!(subkeys.len(), Algorithm::ALL.len());
            for (algorithm, name) in [
                (Algorithm::XChaCha20Poly1305, "xchacha20-poly1305"),
                (Algorithm::Xaes256Gcm, "xaes-256-gcm"),
            ] {
                assert_eq!(
                    hex(key.subkey(algorithm).as_bytes()),
                    subkeys[name].as_str().unwrap()
                );
            }
        }
    }

    // fingerprints#AC-7.1
    #[test]
    fn fingerprint_subkeys_match_the_vectors() {
        let vectors: Value =
            serde_json::from_str(include_str!("../test-vectors/fingerprints-v1.json")).unwrap();
        let keys = vectors["keys"].as_array().unwrap();
        assert!(!keys.is_empty());
        for vector in keys {
            let key = Key::from_text(vector["text"].as_str().unwrap()).unwrap();
            assert_eq!(hex(key.0.as_slice()), vector["key"].as_str().unwrap());
            assert_eq!(key.id().to_string(), vector["key_id"].as_str().unwrap());

            let subkeys = vector["subkeys"].as_object().unwrap();
            assert_eq!(subkeys.len(), FingerprintAlgorithm::ALL.len());
            assert_eq!(
                hex(key
                    .fingerprint_subkey(FingerprintAlgorithm::HmacSha256)
                    .as_bytes()),
                subkeys["hmac-sha-256"].as_str().unwrap()
            );
        }
    }

    // crate-baseline#NFR-4
    #[test]
    fn the_text_form_fits_the_capacity_reserved_for_it() {
        assert!(text_buffer().capacity() >= TEXT_LEN);
        assert_eq!(zeroed_key().to_text().expose().len(), TEXT_LEN);
    }

    // crate-baseline#NFR-4: fails to compile if a field is not erased on drop. The
    // box is dereferenced, so that the type checked is that of its content.
    #[test]
    fn keys_and_subkeys_are_erased_on_drop() {
        fn assert_erased<T: ZeroizeOnDrop>(_: &T) {}
        let key = zeroed_key();
        assert_erased(&*key.0);
        assert_erased(&*key.subkey(Algorithm::XChaCha20Poly1305).0);
        assert_erased(&*key.fingerprint_subkey(FingerprintAlgorithm::HmacSha256).0);
        assert_erased(&key.encoded());
        assert_erased(&text_buffer());
    }

    // crate-baseline#NFR-4: fails to compile without the zeroize features of these
    // crates.
    #[test]
    fn dependencies_erase_their_secrets_on_drop() {
        fn assert_erased<T: ZeroizeOnDrop>() {}
        assert_erased::<Sha256>();
        assert_erased::<XChaCha20Poly1305>();
        assert_erased::<Xaes256Gcm>();
    }

    fn zeroed_key() -> Key {
        Key(zeroed())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
