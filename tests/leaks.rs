//! Debug output and error messages reveal no secret (crate-baseline#NFR-3).

mod algorithms;
mod common;

use std::error::Error;

use algorithms::{ALGORITHMS, keyring_with};
use common::{KEY_A, KEY_B, context, key, keyring, usage};
use trousseau::{
    Algorithm, Ciphertext, ContextError, DecryptError, EncryptError, Fingerprint,
    FingerprintAlgorithm, FingerprintError, FingerprintUsageError, Key, KeyError, Keyring,
    KeyringError, ReencryptError,
};

// crate-baseline#NFR-3. The exact output is compared, so that nothing can be
// added unnoticed.
#[test]
fn debug_output_shows_only_public_values() {
    let context = context("hidden-usage", Some("hidden-record"));
    let id = "eec80030debc29a549d6841c1caa16cd";
    assert_eq!(format!("{:?}", key(KEY_A)), "Key { .. }");
    assert_eq!(format!("{:?}", key(KEY_A).to_text()), "SecretString { .. }");
    assert_eq!(format!("{:?}", key(KEY_A).id()), id);
    assert_eq!(format!("{context:?}"), "Context { .. }");
    assert_eq!(format!("{:?}", Algorithm::default()), "XChaCha20Poly1305");

    for (algorithm, name) in ALGORITHMS
        .into_iter()
        .zip(["XChaCha20Poly1305", "Xaes256Gcm"])
    {
        let keyring = keyring_with(algorithm, KEY_A, &[KEY_B]);
        let ciphertext = keyring.encrypt("hidden-plaintext", &context).unwrap();
        let bytes = keyring.decrypt(&ciphertext, &context).unwrap();
        let string = keyring.decrypt_string(&ciphertext, &context).unwrap();
        let builder = Keyring::builder(key(KEY_A))
            .secondary(key(KEY_B))
            .algorithm(algorithm);

        assert_eq!(format!("{bytes:?}"), "SecretBytes { .. }");
        assert_eq!(format!("{string:?}"), "SecretString { .. }");
        assert_eq!(
            format!("{builder:?}"),
            format!(
                "KeyringBuilder {{ current: Key {{ .. }}, secondary: [Key {{ .. }}], \
                 algorithm: {name}, fingerprint_algorithm: HmacSha256 }}"
            )
        );
        assert_eq!(
            format!("{keyring:?}"),
            format!(
                "Keyring {{ current_key_id: {id}, algorithm: {name}, \
                 fingerprint_algorithm: HmacSha256, .. }}"
            )
        );
        assert_eq!(
            format!("{ciphertext:?}"),
            format!("Ciphertext {{ version: 1, algorithm: Ok({name}), key_id: Ok({id}) }}")
        );
    }
}

// crate-baseline#NFR-3
#[test]
fn the_debug_output_of_fingerprints_shows_only_public_values() {
    let usage = usage("hidden-usage");
    let keyring = keyring(KEY_A, &[]);
    let fingerprint = keyring.fingerprint("hidden-value", &usage);
    let expected = "Fingerprint { version: 1, algorithm: HmacSha256, \
                    key_id: eec80030debc29a549d6841c1caa16cd, .. }";

    assert_eq!(format!("{usage:?}"), "FingerprintUsage { .. }");
    assert_eq!(format!("{fingerprint:?}"), expected);
    assert_eq!(
        format!("{:?}", keyring.fingerprints("hidden-value", &usage)),
        format!("[{expected}]")
    );
    assert_eq!(
        format!("{:?}", FingerprintAlgorithm::default()),
        "HmacSha256"
    );
}

// crate-baseline#NFR-3
#[test]
fn a_refused_fingerprint_is_not_in_the_error() {
    for (bytes, expected) in [
        (
            [0xfe, 0xab, 0xcd],
            "UnsupportedVersion(254) unsupported fingerprint version 254",
        ),
        (
            [1, 0xab, 0xcd],
            "UnsupportedAlgorithm(171) unsupported fingerprint algorithm 171",
        ),
        ([1, 1, 0xcd], "Malformed malformed fingerprint"),
    ] {
        let error = Fingerprint::from_bytes(&bytes).unwrap_err();
        assert_eq!(format!("{error:?} {error}"), expected);
    }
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

// crate-baseline#NFR-3. Errors hold nothing but a key ID, a version or an
// algorithm, so their messages are fixed.
#[test]
fn error_messages_are_fixed_texts() {
    let key_id = key(KEY_A).id();
    let errors: [(&dyn Error, &str); 22] = [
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
            &FingerprintUsageError::Empty,
            "the fingerprint usage is empty",
        ),
        (
            &FingerprintUsageError::TooLong,
            "the fingerprint usage is longer than 255 bytes",
        ),
        (
            &FingerprintError::UnsupportedVersion(2),
            "unsupported fingerprint version 2",
        ),
        (
            &FingerprintError::UnsupportedAlgorithm(255),
            "unsupported fingerprint algorithm 255",
        ),
        (&FingerprintError::Malformed, "malformed fingerprint"),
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
