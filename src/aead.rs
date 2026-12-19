//! The part of the format that depends on the algorithm: what follows the header,
//! and its length limits. Every algorithm has the same layout so far.

use chacha20poly1305::aead::consts::{U16, U24, U32};
use chacha20poly1305::{AeadInOut, Error, KeyInit, XChaCha20Poly1305};
use xaes_256_gcm::Xaes256Gcm;
use zeroize::{Zeroizing, zeroize_stack};

use crate::ciphertext::{HEADER_LEN, has_text_form};
use crate::key::Subkey;
use crate::random::RandomSourceFailed;
use crate::secret::ERASED_STACK_LEN;
use crate::{Algorithm, Context, DecryptError, EncryptError, SecretBytes};

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// How much longer a ciphertext is than its plaintext.
const OVERHEAD: usize = 58;

/// The longest plaintext of format.md, in bytes.
fn max_plaintext_len(algorithm: Algorithm) -> u64 {
    match algorithm {
        // chacha20poly1305 accepts up to 63 bytes more, but panics on them.
        Algorithm::XChaCha20Poly1305 => 274_877_906_816,
        Algorithm::Xaes256Gcm => 68_719_476_704,
    }
}

/// Encrypts, and returns the whole binary form of the ciphertext.
///
/// `subkey` and `header` must be those of `algorithm`.
pub(crate) fn encrypt(
    algorithm: Algorithm,
    subkey: &Subkey,
    header: &[u8; HEADER_LEN],
    context: &Context,
    plaintext: &[u8],
    fill_nonce: impl FnOnce(&mut [u8]) -> Result<(), RandomSourceFailed>,
) -> Result<Vec<u8>, EncryptError> {
    let result = encrypt_on_stack(algorithm, subkey, header, context, plaintext, fill_nonce);
    zeroize_stack::<ERASED_STACK_LEN>();
    result
}

#[inline(never)]
fn encrypt_on_stack(
    algorithm: Algorithm,
    subkey: &Subkey,
    header: &[u8; HEADER_LEN],
    context: &Context,
    plaintext: &[u8],
    fill_nonce: impl FnOnce(&mut [u8]) -> Result<(), RandomSourceFailed>,
) -> Result<Vec<u8>, EncryptError> {
    // Before any copy of the plaintext.
    let len = ciphertext_len(algorithm, plaintext.len())?;

    let mut nonce = [0; NONCE_LEN];
    fill_nonce(&mut nonce).map_err(|_| EncryptError::RandomSource)?;

    // The plaintext is encrypted in place. Until then the buffer is a secret: it
    // is erased on error, and its full capacity is reserved up front.
    let mut bytes = Zeroizing::new(Vec::with_capacity(len));
    bytes.extend_from_slice(header);
    bytes.extend_from_slice(&nonce);
    let content_start = bytes.len();
    bytes.extend_from_slice(plaintext);

    // The range is always valid. An error here is safer than a panic.
    let content = bytes
        .get_mut(content_start..)
        .ok_or(EncryptError::PlaintextTooLong)?;
    let encrypt = match algorithm {
        Algorithm::XChaCha20Poly1305 => encrypt_in_place::<XChaCha20Poly1305>,
        Algorithm::Xaes256Gcm => encrypt_in_place::<Xaes256Gcm>,
    };
    let tag = encrypt(
        subkey,
        &nonce,
        &authenticated_data(header, context),
        content,
    )
    .map_err(|_| EncryptError::PlaintextTooLong)?;
    bytes.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *bytes))
}

/// What follows the header, once its length is known to be valid.
pub(crate) struct Body<'a> {
    algorithm: Algorithm,
    nonce: &'a [u8; NONCE_LEN],
    content: &'a [u8],
    tag: &'a [u8; TAG_LEN],
}

impl<'a> Body<'a> {
    pub(crate) fn parse(algorithm: Algorithm, bytes: &'a [u8]) -> Result<Self, DecryptError> {
        let content_len = content_len(algorithm, bytes.len())?;
        let (nonce, rest) = bytes.split_first_chunk().ok_or(DecryptError::Malformed)?;
        let (content, tag) = rest
            .split_at_checked(content_len)
            .ok_or(DecryptError::Malformed)?;
        let tag = tag.try_into().map_err(|_| DecryptError::Malformed)?;
        Ok(Self {
            algorithm,
            nonce,
            content,
            tag,
        })
    }

    /// `subkey` and `header` must be those of the algorithm given to
    /// [`parse`](Self::parse).
    pub(crate) fn decrypt(
        &self,
        subkey: &Subkey,
        header: &[u8; HEADER_LEN],
        context: &Context,
    ) -> Result<SecretBytes, DecryptError> {
        let result = self.decrypt_on_stack(subkey, header, context);
        zeroize_stack::<ERASED_STACK_LEN>();
        result
    }

    #[inline(never)]
    fn decrypt_on_stack(
        &self,
        subkey: &Subkey,
        header: &[u8; HEADER_LEN],
        context: &Context,
    ) -> Result<SecretBytes, DecryptError> {
        let mut buffer = self.decryption_buffer();
        let decrypt = match self.algorithm {
            Algorithm::XChaCha20Poly1305 => decrypt_in_place::<XChaCha20Poly1305>,
            Algorithm::Xaes256Gcm => decrypt_in_place::<Xaes256Gcm>,
        };
        let data = authenticated_data(header, context);
        decrypt(subkey, self.nonce, &data, &mut buffer, self.tag)
            .map_err(|_| DecryptError::Authentication)?;
        Ok(SecretBytes::new(buffer))
    }

    /// The encrypted content, in a buffer that can become the plaintext.
    fn decryption_buffer(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.content.to_vec())
    }
}

/// Encrypts `content`, and returns the tag. The cipher keeps its own copy of the
/// subkey, and erases it on drop.
fn encrypt_in_place<C>(
    subkey: &Subkey,
    nonce: &[u8; NONCE_LEN],
    authenticated_data: &[u8],
    content: &mut [u8],
) -> Result<[u8; TAG_LEN], Error>
where
    C: KeyInit<KeySize = U32> + AeadInOut<NonceSize = U24, TagSize = U16>,
{
    C::new(subkey.as_bytes().into())
        .encrypt_inout_detached(nonce.into(), authenticated_data, content.into())
        .map(Into::into)
}

/// Checks the tag before it decrypts anything: on error, `content` is still
/// encrypted. The cipher erases its copy of the subkey on drop.
fn decrypt_in_place<C>(
    subkey: &Subkey,
    nonce: &[u8; NONCE_LEN],
    authenticated_data: &[u8],
    content: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Error>
where
    C: KeyInit<KeySize = U32> + AeadInOut<NonceSize = U24, TagSize = U16>,
{
    C::new(subkey.as_bytes().into()).decrypt_inout_detached(
        nonce.into(),
        authenticated_data,
        content.into(),
        tag.into(),
    )
}

fn authenticated_data(header: &[u8; HEADER_LEN], context: &Context) -> Vec<u8> {
    [header.as_slice(), context.encoded()].concat()
}

fn is_valid_plaintext_len(algorithm: Algorithm, len: usize) -> bool {
    u64::try_from(len).is_ok_and(|len| len <= max_plaintext_len(algorithm))
}

/// The length of the encrypted content, from that of what follows the header. Fails
/// if the ciphertext is shorter or longer than the algorithm can produce.
fn content_len(algorithm: Algorithm, body_len: usize) -> Result<usize, DecryptError> {
    body_len
        .checked_sub(NONCE_LEN + TAG_LEN)
        .filter(|len| is_valid_plaintext_len(algorithm, *len))
        .ok_or(DecryptError::Malformed)
}

/// Fails if the plaintext is too long for the algorithm, or if the ciphertext has
/// no text form, which only happens on 32-bit targets.
fn ciphertext_len(algorithm: Algorithm, plaintext_len: usize) -> Result<usize, EncryptError> {
    if !is_valid_plaintext_len(algorithm, plaintext_len) {
        return Err(EncryptError::PlaintextTooLong);
    }
    plaintext_len
        .checked_add(OVERHEAD)
        .filter(|len| has_text_form(*len, usize::MAX))
        .ok_or(EncryptError::PlaintextTooLong)
}

#[cfg(test)]
mod tests {
    use zeroize::ZeroizeOnDrop;

    use super::*;
    use crate::Key;

    const HEADER: [u8; HEADER_LEN] = [0; HEADER_LEN];

    fn subkey(algorithm: Algorithm) -> Subkey {
        Key::from_text("trousseau_key_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
            .unwrap()
            .subkey(algorithm)
    }

    // crate-baseline#NFR-4. A buffer that grew while it was filled would have
    // another capacity.
    #[test]
    fn the_encryption_buffer_is_not_reallocated() {
        let context = Context::for_usage("test").unwrap();
        for algorithm in Algorithm::ALL {
            let subkey = subkey(algorithm);
            for len in [0, 1, 100, 1000] {
                let plaintext = vec![0; len];
                let bytes = encrypt(
                    algorithm,
                    &subkey,
                    &HEADER,
                    &context,
                    &plaintext,
                    |_| Ok(()),
                );
                let bytes = bytes.unwrap();
                assert_eq!(bytes.len(), len + OVERHEAD);
                assert_eq!(bytes.capacity(), bytes.len());
            }
        }
    }

    // crate-baseline#NFR-4: fails to compile if the buffer is not erased on drop.
    #[test]
    fn the_decryption_buffer_is_erased_on_drop() {
        fn assert_erased<T: ZeroizeOnDrop>(_: &T) {}
        let bytes = [0; OVERHEAD - HEADER_LEN + 100];
        for algorithm in Algorithm::ALL {
            let buffer = Body::parse(algorithm, &bytes).unwrap().decryption_buffer();
            assert_erased(&buffer);
            assert_eq!(buffer.len(), 100);
        }
    }

    /// The longest plaintext and the longest ciphertext of each algorithm, from
    /// format.md.
    #[cfg(target_pointer_width = "64")]
    const LONGEST: [(Algorithm, usize, usize); 2] = [
        (
            Algorithm::XChaCha20Poly1305,
            274_877_906_816,
            274_877_906_874,
        ),
        (Algorithm::Xaes256Gcm, 68_719_476_704, 68_719_476_762),
    ];

    // encryption#AC-3.5. Such lengths cannot be tested with real data.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn the_longest_plaintext_to_encrypt_is_that_of_the_format() {
        assert_eq!(LONGEST.map(|(algorithm, ..)| algorithm), Algorithm::ALL);
        for (algorithm, plaintext, ciphertext) in LONGEST {
            let too_long = Err(EncryptError::PlaintextTooLong);
            assert_eq!(ciphertext_len(algorithm, 0), Ok(58));
            assert_eq!(ciphertext_len(algorithm, plaintext), Ok(ciphertext));
            assert_eq!(ciphertext_len(algorithm, plaintext + 1), too_long);
            assert_eq!(ciphertext_len(algorithm, usize::MAX), too_long);
        }
    }

    // encryption#AC-6.8, and encryption#AC-6.6 for the shortest one. `Body::parse`
    // needs the result of this function to find the encrypted content.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn the_longest_ciphertext_to_decrypt_is_that_of_the_format() {
        assert_eq!(LONGEST.map(|(algorithm, ..)| algorithm), Algorithm::ALL);
        for (algorithm, plaintext, ciphertext) in LONGEST {
            let content_len = |ciphertext| content_len(algorithm, ciphertext - HEADER_LEN);
            let malformed = Err(DecryptError::Malformed);
            assert_eq!(content_len(57), malformed);
            assert_eq!(content_len(58), Ok(0));
            assert_eq!(content_len(ciphertext), Ok(plaintext));
            assert_eq!(content_len(ciphertext + 1), malformed);
            assert_eq!(content_len(usize::MAX), malformed);
        }
    }
}
