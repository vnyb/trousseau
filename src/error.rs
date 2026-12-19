use std::error::Error;
use std::fmt;

use crate::KeyId;

/// Why a key could not be read or generated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// The text is not the text form of a key.
    Malformed,
    /// The operating system's random source failed.
    RandomSource,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed key",
            Self::RandomSource => "the random source failed",
        })
    }
}

impl Error for KeyError {}

/// Why a keyring could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyringError {
    /// The same key was given twice, or two keys have the same key ID.
    DuplicateKey,
}

impl fmt::Display for KeyringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DuplicateKey => "the keyring has the same key twice",
        })
    }
}

impl Error for KeyringError {}

/// Why a context could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContextError {
    /// The usage is empty.
    EmptyUsage,
    /// The usage is longer than 255 bytes.
    UsageTooLong,
    /// The record identifier is empty.
    EmptyRecord,
    /// The record identifier is longer than 1,024 bytes.
    RecordTooLong,
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyUsage => "the usage is empty",
            Self::UsageTooLong => "the usage is longer than 255 bytes",
            Self::EmptyRecord => "the record identifier is empty",
            Self::RecordTooLong => "the record identifier is longer than 1024 bytes",
        })
    }
}

impl Error for ContextError {}

/// Why a fingerprint usage could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FingerprintUsageError {
    /// The usage is empty.
    Empty,
    /// The usage is longer than 255 bytes.
    TooLong,
}

impl fmt::Display for FingerprintUsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "the fingerprint usage is empty",
            Self::TooLong => "the fingerprint usage is longer than 255 bytes",
        })
    }
}

impl Error for FingerprintUsageError {}

/// Why a fingerprint could not be read.
///
/// If several errors apply, the first in the order of this list is reported. Text
/// that cannot be decoded, and data of fewer than 2 bytes, are always
/// [`Malformed`](Self::Malformed).
///
/// # Retrying
///
/// [`UnsupportedVersion`](Self::UnsupportedVersion) and
/// [`UnsupportedAlgorithm`](Self::UnsupportedAlgorithm) may be temporary during a
/// deployment, when another instance already uses a newer release.
///
/// They come from data that is **not authenticated**: an attacker who can write to
/// the storage can cause them at will. Limit the number of retries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FingerprintError {
    /// The format version, given here, is not supported. This may be temporary.
    UnsupportedVersion(u8),
    /// The algorithm with this identifier is not supported. This may be temporary.
    UnsupportedAlgorithm(u8),
    /// The data is not a fingerprint.
    Malformed,
}

impl fmt::Display for FingerprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported fingerprint version {version}")
            }
            Self::UnsupportedAlgorithm(id) => {
                write!(f, "unsupported fingerprint algorithm {id}")
            }
            Self::Malformed => f.write_str("malformed fingerprint"),
        }
    }
}

impl Error for FingerprintError {}

/// Why a plaintext could not be encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncryptError {
    /// The plaintext is longer than the algorithm can safely encrypt in one
    /// message: about 256 GiB for XChaCha20-Poly1305, and 64 GiB for
    /// XAES-256-GCM. Or, on a 32-bit target, the ciphertext would be 1 GiB or
    /// more.
    PlaintextTooLong,
    /// The operating system's random source failed.
    RandomSource,
}

impl fmt::Display for EncryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PlaintextTooLong => "the plaintext is too long for the algorithm",
            Self::RandomSource => "the random source failed",
        })
    }
}

impl Error for EncryptError {}

/// Why a ciphertext could not be read or decrypted.
///
/// If several errors apply, the first in the order of this list is reported. Text
/// that cannot be decoded, and data of fewer than 2 bytes, are always
/// [`Malformed`](Self::Malformed).
///
/// # Retrying
///
/// [`UnsupportedVersion`](Self::UnsupportedVersion),
/// [`UnsupportedAlgorithm`](Self::UnsupportedAlgorithm) and
/// [`UnknownKey`](Self::UnknownKey) may be temporary during a deployment, when
/// another instance already uses a newer release or a newer key. The other errors
/// are permanent.
///
/// These three errors come from data that is **not yet authenticated**: an
/// attacker who can write to the storage can cause them at will. Limit the number
/// of retries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecryptError {
    /// The format version is not supported. This may be temporary.
    UnsupportedVersion,
    /// The algorithm is not supported. This may be temporary.
    UnsupportedAlgorithm,
    /// The data is not a ciphertext.
    Malformed,
    /// The keyring does not have the key with this key ID. This may be temporary.
    UnknownKey(KeyId),
    /// The data was altered, or the context is not the one used to encrypt. The
    /// two cases cannot be told apart.
    Authentication,
    /// A string was requested, but the plaintext is not valid UTF-8.
    InvalidText,
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion => f.write_str("unsupported format version"),
            Self::UnsupportedAlgorithm => f.write_str("unsupported algorithm"),
            Self::Malformed => f.write_str("malformed ciphertext"),
            Self::UnknownKey(key_id) => write!(f, "unknown key {key_id}"),
            Self::Authentication => f.write_str("authentication failed"),
            Self::InvalidText => f.write_str("the plaintext is not valid text"),
        }
    }
}

impl Error for DecryptError {}

/// Why a ciphertext could not be re-encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReencryptError {
    /// The ciphertext could not be decrypted. See [`DecryptError`] before
    /// retrying.
    Decrypt(DecryptError),
    /// The plaintext could not be encrypted again.
    Encrypt(EncryptError),
}

impl fmt::Display for ReencryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Decrypt(_) => "cannot decrypt the ciphertext to re-encrypt",
            Self::Encrypt(_) => "cannot encrypt the plaintext again",
        })
    }
}

impl Error for ReencryptError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decrypt(error) => Some(error),
            Self::Encrypt(error) => Some(error),
        }
    }
}
