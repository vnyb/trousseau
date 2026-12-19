use std::fmt;

use zeroize::Zeroizing;

/// How much stack to erase after a computation on secrets
/// (crate-baseline#NFR-4).
///
/// Dependencies leave copies of secrets on the stack. Each computation on secrets
/// is therefore in a function that is never inlined, and its caller then calls
/// `zeroize_stack` with this length, on success and on error.
///
/// The deepest computation was measured at 52 KiB, in a debug build on an x86
/// processor with AVX2. Release builds stay under 5 KiB. XAES-256-GCM stays under
/// 14 KiB in a debug build, but was not measured with VAES or AVX-512. The depth
/// depends on the processor, because dependencies choose their code from its
/// features. Erasing more would only cost time and need a larger stack.
/// `tests/stack.rs` checks that this length is enough, to within 4 KiB, on the
/// processor that runs it.
pub(crate) const ERASED_STACK_LEN: usize = 64 * 1024;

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

    /// Reuses the buffer, so that no copy is made. Gives it back if it is not valid
    /// UTF-8, so that it is still erased.
    pub(crate) fn into_string(mut self) -> Result<SecretString, Self> {
        String::from_utf8(std::mem::take(&mut *self.0))
            .map(|text| SecretString(Zeroizing::new(text)))
            .map_err(|error| Self(Zeroizing::new(error.into_bytes())))
    }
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

    // crate-baseline#NFR-4: fails to compile if a field is not erased on drop.
    #[test]
    fn secrets_are_erased_on_drop() {
        let bytes = SecretBytes::new(Zeroizing::new(b"text".to_vec()));
        assert_erased(&bytes.0);
        let text = bytes.into_string().unwrap();
        assert_erased(&text.0);
    }

    // crate-baseline#NFR-4
    #[test]
    fn valid_text_keeps_its_buffer() {
        let bytes = SecretBytes::new(Zeroizing::new(b"text".to_vec()));
        let buffer = bytes.expose().as_ptr();
        let text = bytes.into_string().unwrap();
        assert_eq!(text.expose().as_ptr(), buffer);
        assert_eq!(text.expose(), "text");
    }

    // crate-baseline#NFR-4: fails to compile if the refused bytes are not erased on
    // drop.
    #[test]
    fn invalid_text_is_given_back_to_be_erased() {
        let bytes = SecretBytes::new(Zeroizing::new(b"text \xff".to_vec()));
        let buffer = bytes.expose().as_ptr();
        let refused = bytes.into_string().unwrap_err();
        assert_erased(&refused.0);
        assert_eq!(refused.expose().as_ptr(), buffer);
        assert_eq!(refused.expose(), b"text \xff");
    }
}
