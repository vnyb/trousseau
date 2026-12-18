use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use ctutils::CtEq;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::{Zeroizing, zeroize_stack};

use crate::ciphertext::decode_text;
use crate::key::Subkey;
use crate::secret::ERASED_STACK_LEN;
use crate::{FingerprintAlgorithm, FingerprintError, FingerprintUsageError, KeyId};

/// The only supported format version. It is separate from that of ciphertexts.
const VERSION: u8 = 0x01;

/// Format version, algorithm identifier, key ID and result.
const LEN: usize = 50;

const RESULT_LEN: usize = 32;

/// The length of the key that HMAC-SHA-256 uses internally.
const SHA_256_BLOCK_LEN: usize = 64;

/// What a fingerprint is for, such as `"account-by-email"`.
///
/// The same value has unrelated fingerprints for two usages. Usages are compared
/// byte for byte. Nothing is normalised, trimmed or changed in case. Choose fixed
/// values: if a usage changes, its stored fingerprints can no longer be found.
///
/// A usage holds no record identifier, because a fingerprint bound to a record
/// could not be used to find it. A [`Context`](crate::Context) is therefore not
/// accepted in its place:
///
/// ```compile_fail,E0308
/// # use trousseau::{Context, Fingerprint, Keyring};
/// # fn f(keyring: &Keyring, context: &Context) -> Fingerprint {
/// keyring.fingerprint("user@example.com", context)
/// # }
/// ```
#[derive(Clone)]
pub struct FingerprintUsage {
    /// The usage after its length, on one byte.
    encoded: Vec<u8>,
}

impl FingerprintUsage {
    /// Creates a usage.
    ///
    /// # Errors
    ///
    /// The usage must be 1 to 255 bytes long.
    pub fn new(usage: impl AsRef<[u8]>) -> Result<Self, FingerprintUsageError> {
        let usage = usage.as_ref();
        if usage.is_empty() {
            return Err(FingerprintUsageError::Empty);
        }
        let len = u8::try_from(usage.len()).map_err(|_| FingerprintUsageError::TooLong)?;
        let mut encoded = vec![len];
        encoded.extend_from_slice(usage);
        Ok(Self { encoded })
    }
}

/// Does not show the content.
impl fmt::Debug for FingerprintUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FingerprintUsage").finish_non_exhaustive()
    }
}

/// What recognises a value without storing it.
///
/// [`Keyring::fingerprint`](crate::Keyring::fingerprint) makes the one to store,
/// and [`Keyring::fingerprints`](crate::Keyring::fingerprints) those to search for.
///
/// It is stored as 50 bytes or as 67 characters. The text form needs no escaping in
/// JSON, in a URL nor as a key of a key-value store.
///
/// The format version, the algorithm and the key ID can be read without a key, to
/// find the fingerprints that still use a given one. **They are not
/// authenticated**: an attacker who can write to the storage can change them, so
/// they do not prove that an old key is no longer needed.
///
/// # Comparing
///
/// `==` takes a time that does not depend on where two fingerprints differ. **A
/// search in a database or a key-value store does not have this property.** Neither
/// would `Hash` and `Ord`, so they are not implemented: an application that needs
/// them uses the [bytes](Self::as_bytes).
#[derive(Clone)]
pub struct Fingerprint {
    algorithm: FingerprintAlgorithm,
    key_id: KeyId,
    /// The whole binary form, with the two fields above.
    bytes: [u8; LEN],
}

impl Fingerprint {
    fn new(algorithm: FingerprintAlgorithm, key_id: KeyId, result: &[u8; RESULT_LEN]) -> Self {
        let mut bytes = [0; LEN];
        let fields = [VERSION, algorithm.id()]
            .into_iter()
            .chain(*key_id.as_bytes())
            .chain(*result);
        for (byte, field) in bytes.iter_mut().zip(fields) {
            *byte = field;
        }
        Self {
            algorithm,
            key_id,
            bytes,
        }
    }

    /// Reads a fingerprint from its text form.
    ///
    /// This does not prove that a key of a keyring produced it.
    ///
    /// The text is decoded entirely. Limit the size of untrusted text before
    /// passing it.
    ///
    /// # Errors
    ///
    /// Any [`FingerprintError`]. The version and the algorithm are **not
    /// authenticated**: see the advice on [retries](FingerprintError#retrying). On a
    /// 32-bit target, text that has 1 GiB or more once decoded is malformed,
    /// whatever its version.
    pub fn from_text(text: &str) -> Result<Self, FingerprintError> {
        Self::from_bytes(&decode_text(text).ok_or(FingerprintError::Malformed)?)
    }

    /// Reads a fingerprint from its binary form.
    ///
    /// This does not prove that a key of a keyring produced it.
    ///
    /// # Errors
    ///
    /// Any [`FingerprintError`]. The version and the algorithm are **not
    /// authenticated**: see the advice on [retries](FingerprintError#retrying).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FingerprintError> {
        // The order of these steps decides which error is reported.
        let &[version, algorithm_id, ..] = bytes else {
            return Err(FingerprintError::Malformed);
        };
        if version != VERSION {
            return Err(FingerprintError::UnsupportedVersion(version));
        }
        let algorithm = FingerprintAlgorithm::from_id(algorithm_id)
            .ok_or(FingerprintError::UnsupportedAlgorithm(algorithm_id))?;
        let bytes: [u8; LEN] = bytes.try_into().map_err(|_| FingerprintError::Malformed)?;

        let [_, _, rest @ ..] = &bytes;
        let (key_id, _) = rest
            .split_first_chunk()
            .ok_or(FingerprintError::Malformed)?;
        Ok(Self {
            algorithm,
            key_id: KeyId::new(*key_id),
            bytes,
        })
    }

    /// Returns the binary form.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 50] {
        &self.bytes
    }

    /// Writes the fingerprint in its text form, 67 characters of base64url without
    /// padding.
    #[must_use]
    pub fn to_text(&self) -> String {
        Base64UrlUnpadded::encode_string(&self.bytes)
    }

    /// Returns the format version. It is not authenticated.
    #[must_use]
    pub fn version(&self) -> u8 {
        let [version, ..] = self.bytes;
        version
    }

    /// Returns the algorithm. It is not authenticated.
    #[must_use]
    pub fn algorithm(&self) -> FingerprintAlgorithm {
        self.algorithm
    }

    /// Returns the ID of the key. It is not authenticated.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }
}

/// Compares in a time that does not depend on where the fingerprints differ.
impl PartialEq for Fingerprint {
    fn eq(&self, other: &Self) -> bool {
        // The binary form holds the other fields.
        self.bytes.ct_eq(&other.bytes).to_bool()
    }
}

impl Eq for Fingerprint {}

/// Shows only the format version, the algorithm and the key ID.
impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fingerprint")
            .field("version", &self.version())
            .field("algorithm", &self.algorithm)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// Computes a fingerprint. `subkey` is that of the key `key_id` for `algorithm`.
pub(crate) fn compute(
    algorithm: FingerprintAlgorithm,
    key_id: KeyId,
    subkey: &Subkey,
    usage: &FingerprintUsage,
    value: &[u8],
) -> Fingerprint {
    let result = match algorithm {
        FingerprintAlgorithm::HmacSha256 => hmac_sha_256_on_stack(subkey, usage, value),
    };
    let fingerprint = Fingerprint::new(algorithm, key_id, &result);
    zeroize_stack::<ERASED_STACK_LEN>();
    fingerprint
}

/// The value is read in place: only the parts of it that do not fill a block are
/// copied, in the HMAC state.
#[inline(never)]
fn hmac_sha_256_on_stack(
    subkey: &Subkey,
    usage: &FingerprintUsage,
    value: &[u8],
) -> [u8; RESULT_LEN] {
    // HMAC pads a shorter key with zeros to the length of a block (RFC 2104,
    // section 2). Doing it here gives the same result through a constructor that
    // takes a fixed length, and so cannot fail.
    let mut key = Zeroizing::new([0; SHA_256_BLOCK_LEN]);
    for (padded, byte) in key.iter_mut().zip(subkey.as_bytes()) {
        *padded = *byte;
    }
    let key: &[u8; SHA_256_BLOCK_LEN] = &key;
    let mut mac = Hmac::<Sha256>::new(key.into());
    // The length of the usage comes first, so two different pairs never give the
    // same input.
    mac.update(&usage.encoded);
    mac.update(value);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use hmac::block_api::HmacCore;
    use hmac::digest::block_api::{Buffer, CoreProxy};
    use zeroize::ZeroizeOnDrop;

    use super::*;

    // crate-baseline#NFR-4: fails to compile without the zeroize features of these
    // crates. `Hmac` has no such marker, so this checks what it is made of.
    #[test]
    fn the_hmac_state_is_erased_on_drop() {
        fn assert_erased<T: ZeroizeOnDrop>() {}
        assert_erased::<<Sha256 as CoreProxy>::Core>();
        assert_erased::<Buffer<HmacCore<Sha256>>>();
    }

    // fingerprints#FR-5: an algorithm that can be computed can also be read.
    #[test]
    fn every_algorithm_is_found_by_its_identifier() {
        for algorithm in FingerprintAlgorithm::ALL {
            let id = algorithm.id();
            assert_eq!(FingerprintAlgorithm::from_id(id), Some(algorithm));
        }
        assert!(FingerprintAlgorithm::ALL.contains(&FingerprintAlgorithm::default()));
        assert_eq!(FingerprintAlgorithm::from_id(0x00), None);
        assert_eq!(FingerprintAlgorithm::from_id(0xff), None);
    }
}
