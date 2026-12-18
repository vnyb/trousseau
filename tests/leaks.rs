//! Debug output and error messages reveal no secret (crate-baseline#NFR-3).

mod common;

use std::error::Error;

use common::{KEY_A, KEY_B, context, key, keyring};
use trousseau::{
    Algorithm, Ciphertext, ContextError, DecryptError, EncryptError, Key, KeyError, Keyring,
    KeyringError, ReencryptError,
};

// crate-baseline#NFR-3. The exact output is compared, so that nothing can be
// added unnoticed.
#[test]
fn debug_output_shows_only_public_values() {
    let keyring = keyring(KEY_A, &[KEY_B]);
    let context = context("hidden-usage", Some("hidden-record"));
    let ciphertext = keyring.encrypt("hidden-plaintext", &context).unwrap();
    let bytes = keyring.decrypt(&ciphertext, &context).unwrap();
    let string = keyring.decrypt_string(&ciphertext, &context).unwrap();
    let builder = Keyring::builder(key(KEY_A)).decryption_only(key(KEY_B));
    let id = "eec80030debc29a549d6841c1caa16cd";

    assert_eq!(format!("{:?}", key(KEY_A)), "Key { .. }");
    assert_eq!(format!("{:?}", key(KEY_A).to_text()), "SecretString { .. }");
    assert_eq!(format!("{:?}", key(KEY_A).id()), id);
    assert_eq!(format!("{context:?}"), "Context { .. }");
    assert_eq!(format!("{bytes:?}"), "SecretBytes { .. }");
    assert_eq!(format!("{string:?}"), "SecretString { .. }");
    assert_eq!(
        format!("{builder:?}"),
        "KeyringBuilder { current: Key { .. }, decryption_only: [Key { .. }], \
         algorithm: XChaCha20Poly1305 }"
    );
    assert_eq!(
        format!("{keyring:?}"),
        format!("Keyring {{ current_key_id: {id}, algorithm: XChaCha20Poly1305, .. }}")
    );
    assert_eq!(
        format!("{ciphertext:?}"),
        format!("Ciphertext {{ version: 1, algorithm: Ok(XChaCha20Poly1305), key_id: Ok({id}) }}")
    );
    assert_eq!(format!("{:?}", Algorithm::default()), "XChaCha20Poly1305");
}

// crate-baseline#NFR-3
#[test]
fn the_debug_output_of_an_invalid_ciphertext_shows_no_data() {
    let ciphertext = Ciphertext::from_bytes(&[1, 0xab, 0xcd]).unwrap();
    assert_eq!(
        format!("{ciphertext:?}"),
        "Ciphertext { version: 1, algorithm: Err(UnsupportedAlgorithm), key_id: Err(Malformed) }"
    );
}

// crate-baseline#NFR-3. Errors hold nothing but a key ID, so their messages are
// fixed.
#[test]
fn error_messages_are_fixed_texts() {
    let key_id = key(KEY_A).id();
    let errors: [(&dyn Error, &str); 17] = [
        (&KeyError::Malformed, "malformed key"),
        (&KeyError::RandomSource, "the random source failed"),
        (
            &KeyringError::DuplicateKey,
            "the keyring has the same key twice",
        ),
        (&ContextError::EmptyUsage, "the usage is empty"),
        (
            &ContextError::UsageTooLong,
            "the usage is longer than 255 bytes",
        ),
        (&ContextError::EmptyRecord, "the record identifier is empty"),
        (
            &ContextError::RecordTooLong,
            "the record identifier is longer than 1024 bytes",
        ),
        (
            &EncryptError::PlaintextTooLong,
            "the plaintext is too long for the algorithm",
        ),
        (&EncryptError::RandomSource, "the random source failed"),
        (
            &DecryptError::UnsupportedVersion,
            "unsupported format version",
        ),
        (&DecryptError::UnsupportedAlgorithm, "unsupported algorithm"),
        (&DecryptError::Malformed, "malformed ciphertext"),
        (
            &DecryptError::UnknownKey(key_id),
            "unknown key eec80030debc29a549d6841c1caa16cd",
        ),
        (&DecryptError::Authentication, "authentication failed"),
        (
            &DecryptError::InvalidText,
            "the plaintext is not valid text",
        ),
        (
            &ReencryptError::Decrypt(DecryptError::Authentication),
            "cannot decrypt the ciphertext to re-encrypt",
        ),
        (
            &ReencryptError::Encrypt(EncryptError::RandomSource),
            "cannot encrypt the plaintext again",
        ),
    ];
    for (error, message) in errors {
        assert_eq!(error.to_string(), message);
    }
}

// crate-baseline#NFR-3
#[test]
fn a_refused_key_is_not_in_the_error() {
    let error = Key::from_text("trousseau_key_hidden").unwrap_err();
    assert_eq!(format!("{error:?} {error}"), "Malformed malformed key");
}
