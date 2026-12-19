use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};

use crate::{Algorithm, DecryptError, KeyId};

/// The only supported format version, and the one written.
pub(crate) const VERSION: u8 = 0x01;

/// Format version, algorithm identifier and key ID.
pub(crate) const HEADER_LEN: usize = 18;

/// An encrypted secret, with what is needed to find its key.
///
/// It is stored as bytes or as text. The text form needs no escaping in JSON nor
/// in a URL.
///
/// The format version, the algorithm and the key ID can be read without a key, to
/// find the data that still uses a given one. **They are not authenticated** until
/// decryption succeeds: an attacker who can write to the storage can change them.
///
/// Reading a ciphertext does not check it entirely. Decryption does.
#[derive(Clone, PartialEq, Eq)]
pub struct Ciphertext {
    version: u8,
    algorithm_id: u8,
    /// The whole binary form, with the two fields above.
    bytes: Vec<u8>,
}

impl Ciphertext {
    /// Reads a ciphertext from its text form.
    ///
    /// The text and the ciphertext are held entirely in memory. Limit the size of
    /// untrusted text before passing it.
    ///
    /// # Errors
    ///
    /// [`DecryptError::Malformed`] if the text cannot be decoded, or has fewer
    /// than 2 bytes once decoded. On a 32-bit target, also if it has 1 GiB or more
    /// once decoded.
    pub fn from_text(text: &str) -> Result<Self, DecryptError> {
        Self::from_vec(decode_text(text).ok_or(DecryptError::Malformed)?)
    }

    /// Reads a ciphertext from its binary form, which is copied.
    ///
    /// The ciphertext is held entirely in memory. Limit the size of untrusted
    /// data before passing it.
    ///
    /// # Errors
    ///
    /// [`DecryptError::Malformed`] if there are fewer than 2 bytes. On a 32-bit
    /// target, also if there are 1 GiB or more.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecryptError> {
        // Before the copy.
        check_len(bytes.len())?;
        Self::from_vec(bytes.to_vec())
    }

    fn from_vec(bytes: Vec<u8>) -> Result<Self, DecryptError> {
        check_len(bytes.len())?;
        let &[version, algorithm_id, ..] = bytes.as_slice() else {
            return Err(DecryptError::Malformed);
        };
        Ok(Self {
            version,
            algorithm_id,
            bytes,
        })
    }

    /// Wraps the result of an encryption, which starts with
    /// `header(algorithm, _)` and whose length satisfies [`has_text_form`].
    pub(crate) fn from_encryption(algorithm: Algorithm, bytes: Vec<u8>) -> Self {
        Self {
            version: VERSION,
            algorithm_id: algorithm.id(),
            bytes,
        }
    }

    /// Writes the ciphertext in its text form, base64url without padding.
    #[must_use]
    pub fn to_text(&self) -> String {
        Base64UrlUnpadded::encode_string(&self.bytes)
    }

    /// Returns the binary form.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the format version, even if it is not supported.
    ///
    /// It is not authenticated until decryption succeeds.
    #[must_use]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Returns the algorithm.
    ///
    /// Read it before decrypting or re-encrypting if you accept only some algorithms:
    /// a keyring decrypts them all.
    ///
    /// It is not authenticated until decryption succeeds.
    ///
    /// # Errors
    ///
    /// [`DecryptError::UnsupportedVersion`], then
    /// [`DecryptError::UnsupportedAlgorithm`].
    pub fn algorithm(&self) -> Result<Algorithm, DecryptError> {
        self.check_version()?;
        Algorithm::from_id(self.algorithm_id).ok_or(DecryptError::UnsupportedAlgorithm)
    }

    /// Returns the ID of the key, even if the algorithm is not supported.
    ///
    /// It is not authenticated until decryption succeeds.
    ///
    /// # Errors
    ///
    /// [`DecryptError::UnsupportedVersion`], then [`DecryptError::Malformed`] if
    /// the data is too short to have a key ID.
    pub fn key_id(&self) -> Result<KeyId, DecryptError> {
        self.check_version()?;
        let (header, _) = self.split_header()?;
        let [_, _, key_id @ ..] = *header;
        Ok(KeyId::new(key_id))
    }

    /// Splits the header from what depends on the algorithm.
    pub(crate) fn split_header(&self) -> Result<(&[u8; HEADER_LEN], &[u8]), DecryptError> {
        self.bytes
            .split_first_chunk()
            .ok_or(DecryptError::Malformed)
    }

    fn check_version(&self) -> Result<(), DecryptError> {
        if self.version == VERSION {
            Ok(())
        } else {
            Err(DecryptError::UnsupportedVersion)
        }
    }
}

/// Whether a ciphertext of `len` bytes can be written as text, on a target where
/// `usize::MAX` is `max`.
///
/// base64ct multiplies the length by 4, and panics if that overflows. This happens
/// from 1 GiB on 32-bit targets. No `Vec` is that long on 64-bit targets, so `max`
/// is a parameter to let them test the limit.
pub(crate) fn has_text_form(len: usize, max: usize) -> bool {
    len <= max / 4
}

fn check_len(len: usize) -> Result<(), DecryptError> {
    if has_text_form(len, usize::MAX) {
        Ok(())
    } else {
        Err(DecryptError::Malformed)
    }
}

/// Decodes the text form, which is the same for ciphertexts and fingerprints.
/// Returns `None` if the text is malformed, or too long for a 32-bit target.
pub(crate) fn decode_text(text: &str) -> Option<Vec<u8>> {
    if !has_text_form(decoded_len(text.len()), usize::MAX) {
        return None;
    }
    // Refuses padding and non-zero unused bits.
    Base64UrlUnpadded::decode_vec(text).ok()
}

/// The length in bytes of a text form, rounded down if the text is malformed.
fn decoded_len(text_len: usize) -> usize {
    text_len.saturating_sub(text_len.div_ceil(4))
}

/// Shows only the format version, the algorithm and the key ID.
impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ciphertext")
            .field("version", &self.version)
            .field("algorithm", &self.algorithm())
            .field("key_id", &self.key_id())
            .finish()
    }
}

/// Builds the header of a new ciphertext.
pub(crate) fn header(algorithm: Algorithm, key_id: KeyId) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    let [version, algorithm_id, id @ ..] = &mut header;
    *version = VERSION;
    *algorithm_id = algorithm.id();
    *id = *key_id.as_bytes();
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    // crate-baseline#NFR-5
    #[test]
    fn a_length_that_overflows_once_multiplied_by_4_has_no_text_form() {
        let max_32_bit = usize::try_from(u32::MAX).unwrap();
        assert!(has_text_form(0x3fff_ffff, max_32_bit));
        assert!(!has_text_form(0x4000_0000, max_32_bit));
        assert!(has_text_form(usize::MAX / 4, usize::MAX));
        assert!(!has_text_form(usize::MAX / 4 + 1, usize::MAX));
    }

    // crate-baseline#NFR-5
    #[test]
    fn an_impossible_length_is_malformed() {
        assert_eq!(check_len(usize::MAX / 4), Ok(()));
        assert_eq!(check_len(usize::MAX / 4 + 1), Err(DecryptError::Malformed));
    }

    #[test]
    fn the_decoded_length_is_known_before_decoding() {
        for len in 0..10 {
            let text = Base64UrlUnpadded::encode_string(&vec![0; len]);
            assert_eq!(decoded_len(text.len()), len);
        }
        assert_eq!(decoded_len(0), 0);
        assert_eq!(decoded_len(usize::MAX), usize::MAX / 4 * 3 + 2);
    }
}
