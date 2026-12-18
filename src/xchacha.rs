//! The part of the format that is specific to XChaCha20-Poly1305: what follows the
//! header, and its length limits.

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use zeroize::{Zeroizing, zeroize_stack};

use crate::ciphertext::{HEADER_LEN, has_text_form};
use crate::key::Subkey;
use crate::random::RandomSourceFailed;
use crate::secret::ERASED_STACK_LEN;
use crate::{Context, DecryptError, EncryptError, SecretBytes};

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// How much longer a ciphertext is than its plaintext.
const OVERHEAD: usize = 58;

/// The longest plaintext of format.md. chacha20poly1305 accepts up to 63 bytes
/// more, but panics on them.
const MAX_PLAINTEXT_LEN: u64 = 274_877_906_816;

/// Encrypts, and returns the whole binary form of the ciphertext.
pub(crate) fn encrypt(
    subkey: &Subkey,
    header: &[u8; HEADER_LEN],
    context: &Context,
    plaintext: &[u8],
    fill_nonce: impl FnOnce(&mut [u8]) -> Result<(), RandomSourceFailed>,
) -> Result<Vec<u8>, EncryptError> {
    let result = encrypt_on_stack(subkey, header, context, plaintext, fill_nonce);
    zeroize_stack::<ERASED_STACK_LEN>();
    result
}

#[inline(never)]
fn encrypt_on_stack(
    subkey: &Subkey,
    header: &[u8; HEADER_LEN],
    context: &Context,
    plaintext: &[u8],
    fill_nonce: impl FnOnce(&mut [u8]) -> Result<(), RandomSourceFailed>,
) -> Result<Vec<u8>, EncryptError> {
    let len = ciphertext_len(plaintext.len()).ok_or(EncryptError::PlaintextTooLong)?;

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
    let tag = cipher(subkey)
        .encrypt_inout_detached(
            &nonce.into(),
            &authenticated_data(header, context),
            content.into(),
        )
        .map_err(|_| EncryptError::PlaintextTooLong)?;
    bytes.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *bytes))
}

/// What follows the header, once its length is known to be valid.
pub(crate) struct Body<'a> {
    nonce: &'a [u8; NONCE_LEN],
    content: &'a [u8],
    tag: &'a [u8; TAG_LEN],
}

impl<'a> Body<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, DecryptError> {
        let (nonce, rest) = bytes.split_first_chunk().ok_or(DecryptError::Malformed)?;
        let (content, tag) = rest.split_last_chunk().ok_or(DecryptError::Malformed)?;
        if !is_valid_plaintext_len(content.len()) {
            return Err(DecryptError::Malformed);
        }
        Ok(Self {
            nonce,
            content,
            tag,
        })
    }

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
        // The tag is checked before anything is decrypted: on error, the buffer
        // still holds the encrypted content.
        cipher(subkey)
            .decrypt_inout_detached(
                &(*self.nonce).into(),
                &authenticated_data(header, context),
                buffer.as_mut_slice().into(),
                &(*self.tag).into(),
            )
            .map_err(|_| DecryptError::Authentication)?;
        Ok(SecretBytes::new(buffer))
    }

    /// The encrypted content, in a buffer that can become the plaintext.
    fn decryption_buffer(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.content.to_vec())
    }
}

/// The cipher keeps its own copy of the subkey, and erases it on drop.
fn cipher(subkey: &Subkey) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(subkey.as_bytes().into())
}

fn authenticated_data(header: &[u8; HEADER_LEN], context: &Context) -> Vec<u8> {
    [header.as_slice(), context.encoded()].concat()
}

fn is_valid_plaintext_len(len: usize) -> bool {
    u64::try_from(len).is_ok_and(|len| len <= MAX_PLAINTEXT_LEN)
}

/// Returns `None` if the plaintext is too long for the algorithm, or if the
/// ciphertext has no text form, which only happens on 32-bit targets.
fn ciphertext_len(plaintext_len: usize) -> Option<usize> {
    if !is_valid_plaintext_len(plaintext_len) {
        return None;
    }
    let len = plaintext_len.checked_add(OVERHEAD)?;
    has_text_form(len, usize::MAX).then_some(len)
}

#[cfg(test)]
mod tests {
    use zeroize::ZeroizeOnDrop;

    use super::*;
    use crate::{Algorithm, Key};

    const HEADER: [u8; HEADER_LEN] = [0; HEADER_LEN];

    fn subkey() -> Subkey {
        Key::from_text("trousseau_key_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
            .unwrap()
            .subkey(Algorithm::XChaCha20Poly1305)
    }

    // crate-baseline#NFR-4. A buffer that grew while it was filled would have
    // another capacity.
    #[test]
    fn the_encryption_buffer_is_not_reallocated() {
        let context = Context::for_usage("test").unwrap();
        for len in [0, 1, 100, 1000] {
            let plaintext = vec![0; len];
            let bytes = encrypt(&subkey(), &HEADER, &context, &plaintext, |_| Ok(())).unwrap();
            assert_eq!(bytes.len(), len + OVERHEAD);
            assert_eq!(bytes.capacity(), bytes.len());
        }
    }

    // crate-baseline#NFR-4: fails to compile if the buffer is not erased on drop.
    #[test]
    fn the_decryption_buffer_is_erased_on_drop() {
        fn assert_erased<T: ZeroizeOnDrop>(_: &T) {}
        let bytes = [0; OVERHEAD - HEADER_LEN + 100];
        let buffer = Body::parse(&bytes).unwrap().decryption_buffer();
        assert_erased(&buffer);
        assert_eq!(buffer.len(), 100);
    }

    // encryption#FR-3 and encryption#FR-6. Such lengths cannot be tested with real
    // data.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn length_limits_are_those_of_the_format() {
        assert_eq!(ciphertext_len(0), Some(58));
        assert_eq!(ciphertext_len(274_877_906_816), Some(274_877_906_874));
        assert_eq!(ciphertext_len(274_877_906_817), None);
        assert_eq!(ciphertext_len(usize::MAX), None);

        // Decryption applies this limit to the encrypted content.
        assert!(is_valid_plaintext_len(274_877_906_816));
        assert!(!is_valid_plaintext_len(274_877_906_817));
    }
}
