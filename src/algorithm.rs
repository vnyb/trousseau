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
