/// The authenticated encryption algorithm that protects a plaintext.
///
/// Every algorithm of this list is safe. The default suits every use.
///
/// Choose a new algorithm only once every running instance can decrypt it. An
/// instance that cannot reports
/// [`DecryptError::UnsupportedAlgorithm`](crate::DecryptError::UnsupportedAlgorithm).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Algorithm {
    /// XChaCha20-Poly1305, with a random 192-bit nonce.
    #[default]
    XChaCha20Poly1305,
}

impl Algorithm {
    /// The identifier written in the header of a ciphertext.
    pub(crate) fn id(self) -> u8 {
        match self {
            Self::XChaCha20Poly1305 => 0x01,
        }
    }

    pub(crate) fn from_id(id: u8) -> Option<Self> {
        match id {
            0x01 => Some(Self::XChaCha20Poly1305),
            _ => None,
        }
    }

    /// The HKDF `info` of the subkey for this algorithm.
    pub(crate) fn subkey_info(self) -> &'static [u8] {
        match self {
            Self::XChaCha20Poly1305 => b"trousseau/subkey/xchacha20-poly1305",
        }
    }
}

/// The keyed function that computes the result of a fingerprint.
///
/// Every algorithm of this list is safe. The default suits every use.
///
/// Before choosing a new algorithm, read
/// [`KeyringBuilder::fingerprint_algorithm`](crate::KeyringBuilder::fingerprint_algorithm).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum FingerprintAlgorithm {
    /// HMAC-SHA-256, with its full output of 256 bits.
    #[default]
    HmacSha256,
}

impl FingerprintAlgorithm {
    /// Every supported algorithm. A search uses all of them, and only the
    /// fingerprints of these algorithms can be read.
    pub(crate) const ALL: [Self; 1] = [Self::HmacSha256];

    /// The identifier written in a fingerprint.
    pub(crate) fn id(self) -> u8 {
        match self {
            Self::HmacSha256 => 0x01,
        }
    }

    pub(crate) fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|algorithm| algorithm.id() == id)
    }

    /// The HKDF `info` of the subkey for this algorithm.
    pub(crate) fn subkey_info(self) -> &'static [u8] {
        match self {
            Self::HmacSha256 => b"trousseau/subkey/fingerprint/hmac-sha-256",
        }
    }
}
