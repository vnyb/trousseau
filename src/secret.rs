use std::fmt;

use zeroize::Zeroizing;

use crate::DecryptError;

/// How much stack to erase after a computation on secrets (NFR-4).
///
/// Dependencies leave copies of secrets on the stack. Each computation on secrets
/// is therefore in a function that is never inlined, and its caller then calls
/// `zeroize_stack` with this length, on success and on error.
///
/// The deepest computation was measured at 29 KiB, in a debug build. Erasing more
/// would only cost time and need a larger stack.
pub(crate) const ERASED_STACK_LEN: usize = 32 * 1024;

/// Secret bytes, erased from memory on drop.
///
/// The debug output does not show the content. Copies made from
/// [`expose`](Self::expose) are not erased.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// `bytes` must never have been reallocated, or an unerased copy is left.
    pub(crate) fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// Gives access to the secret.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Reuses the buffer, so that no copy is made.
    pub(crate) fn into_string(self) -> Result<SecretString, DecryptError> {
        match into_text(self.0) {
            Ok(text) => Ok(SecretString(text)),
            Err(_erased_on_drop) => Err(DecryptError::InvalidText),
        }
    }
}

/// Gives the buffer back if it is not valid UTF-8, so that it is still erased.
fn into_text(mut bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, Zeroizing<Vec<u8>>> {
    String::from_utf8(std::mem::take(&mut *bytes))
        .map(Zeroizing::new)
        .map_err(|error| Zeroizing::new(error.into_bytes()))
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBytes").finish_non_exhaustive()
    }
}

/// Secret text, erased from memory on drop.
///
/// The debug output does not show the content. Copies made from
/// [`expose`](Self::expose) are not erased.
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// `text` must never have been reallocated, or an unerased copy is left.
    pub(crate) fn new(text: Zeroizing<String>) -> Self {
        Self(text)
    }

    /// Gives access to the secret.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretString").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use zeroize::ZeroizeOnDrop;

    use super::*;

    fn assert_erased<T: ZeroizeOnDrop>(_: &T) {}

    // NFR-4: fails to compile if a field is not erased on drop.
    #[test]
    fn secrets_are_erased_on_drop() {
        let bytes = SecretBytes::new(Zeroizing::new(b"text".to_vec()));
        assert_erased(&bytes.0);
        let text = bytes.into_string().unwrap();
        assert_erased(&text.0);
    }

    // NFR-4
    #[test]
    fn valid_text_keeps_its_buffer() {
        let bytes = Zeroizing::new(b"text".to_vec());
        let buffer = bytes.as_ptr();
        let text = into_text(bytes).unwrap();
        assert_eq!(text.as_ptr(), buffer);
        assert_eq!(*text, "text");
    }

    // NFR-4: fails to compile if the refused bytes are not erased on drop.
    #[test]
    fn invalid_text_is_given_back_to_be_erased() {
        let bytes = Zeroizing::new(b"text \xff".to_vec());
        let buffer = bytes.as_ptr();
        let refused = into_text(bytes).unwrap_err();
        assert_erased(&refused);
        assert_eq!(refused.as_ptr(), buffer);
        assert_eq!(*refused, b"text \xff");
    }
}
