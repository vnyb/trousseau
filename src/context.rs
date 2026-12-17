use std::fmt;

use crate::ContextError;

const MAX_RECORD_LEN: usize = 1024;

/// What a ciphertext is for.
///
/// A context is made of a usage, the kind of data, and an optional record
/// identifier, the item the data belongs to. It is authenticated but not stored:
/// the same one must be supplied again to decrypt.
///
/// Contexts are compared byte for byte. Nothing is normalised, trimmed or changed
/// in case. Prefer stable values: if a record identifier changes, its ciphertexts
/// can no longer be decrypted.
#[derive(Clone)]
pub struct Context {
    /// The part of the authenticated data that follows the header: each part
    /// after its length, 0 standing for an absent record identifier.
    encoded: Vec<u8>,
}

impl Context {
    /// Creates a context for the data of one record, such as `"api-token"` and
    /// `"user-42"`.
    ///
    /// # Errors
    ///
    /// The usage must be 1 to 255 bytes long, and the record identifier 1 to
    /// 1,024 bytes long. An empty record identifier is refused, not treated as
    /// absent.
    pub fn for_record(
        usage: impl AsRef<[u8]>,
        record: impl AsRef<[u8]>,
    ) -> Result<Self, ContextError> {
        let mut encoded = encode_usage(usage.as_ref())?;
        let record = record.as_ref();
        if record.is_empty() {
            return Err(ContextError::EmptyRecord);
        }
        if record.len() > MAX_RECORD_LEN {
            return Err(ContextError::RecordTooLong);
        }
        let len = u16::try_from(record.len()).map_err(|_| ContextError::RecordTooLong)?;
        encoded.extend_from_slice(&len.to_be_bytes());
        encoded.extend_from_slice(record);
        Ok(Self { encoded })
    }

    /// Creates a context for data that does not belong to a record.
    ///
    /// Prefer [`for_record`](Self::for_record) when there are several items of the
    /// same kind. Otherwise, an attacker who can write to the storage can swap
    /// their ciphertexts.
    ///
    /// # Errors
    ///
    /// The usage must be 1 to 255 bytes long.
    pub fn for_usage(usage: impl AsRef<[u8]>) -> Result<Self, ContextError> {
        let mut encoded = encode_usage(usage.as_ref())?;
        encoded.extend_from_slice(&0u16.to_be_bytes());
        Ok(Self { encoded })
    }

    pub(crate) fn encoded(&self) -> &[u8] {
        &self.encoded
    }
}

fn encode_usage(usage: &[u8]) -> Result<Vec<u8>, ContextError> {
    if usage.is_empty() {
        return Err(ContextError::EmptyUsage);
    }
    let len = u8::try_from(usage.len()).map_err(|_| ContextError::UsageTooLong)?;
    let mut encoded = vec![len];
    encoded.extend_from_slice(usage);
    Ok(encoded)
}

/// Does not show the content, which may identify a person.
impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context").finish_non_exhaustive()
    }
}
