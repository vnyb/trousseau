//! Property tests: round trips, and parsers on arbitrary input.

mod common;

use common::{KEY_A, KEY_B, context, keyring};
use proptest::collection::vec;
use proptest::prelude::*;
use trousseau::{Ciphertext, Context, DecryptError, Key};

proptest! {
    // encryption#AC-4.1 and encryption#AC-8.1
    #[test]
    fn any_plaintext_round_trips(
        plaintext in vec(any::<u8>(), 0..300),
        usage in vec(any::<u8>(), 1..=255),
        record in proptest::option::of(vec(any::<u8>(), 1..=1024)),
    ) {
        let keyring = keyring(KEY_A, &[]);
        let context = match record {
            Some(record) => Context::for_record(usage, record),
            None => Context::for_usage(usage),
        }
        .unwrap();
        let text = keyring.encrypt(&plaintext, &context).unwrap().to_text();
        let ciphertext = Ciphertext::from_text(&text).unwrap();
        prop_assert_eq!(ciphertext.as_bytes().len().checked_sub(58), Some(plaintext.len()));
        let secret = keyring.decrypt(&ciphertext, &context).unwrap();
        prop_assert_eq!(secret.expose(), plaintext);
    }

    // encryption#AC-4.1
    #[test]
    fn any_string_round_trips(plaintext in any::<String>()) {
        let keyring = keyring(KEY_A, &[]);
        let context = context("test", None);
        let ciphertext = keyring.encrypt(&plaintext, &context).unwrap();
        let secret = keyring.decrypt_string(&ciphertext, &context).unwrap();
        prop_assert_eq!(secret.expose(), plaintext);
    }

    // encryption#AC-10.1
    #[test]
    fn any_plaintext_survives_reencryption(plaintext in vec(any::<u8>(), 0..300)) {
        let context = context("test", None);
        let old = keyring(KEY_A, &[]).encrypt(&plaintext, &context).unwrap();
        let renewed = keyring(KEY_B, &[KEY_A]).reencrypt(&old, &context).unwrap();
        let secret = keyring(KEY_B, &[]).decrypt(&renewed, &context).unwrap();
        prop_assert_eq!(secret.expose(), plaintext);
    }

    // encryption#FR-5: contexts that differ are never equal.
    #[test]
    fn different_contexts_are_never_equal(
        one in (vec(0..2u8, 1..4), proptest::option::of(vec(0..2u8, 1..4))),
        two in (vec(0..2u8, 1..4), proptest::option::of(vec(0..2u8, 1..4))),
    ) {
        let build = |(usage, record): &(Vec<u8>, Option<Vec<u8>>)| match record {
            Some(record) => Context::for_record(usage, record),
            None => Context::for_usage(usage),
        }
        .unwrap();
        let keyring = keyring(KEY_A, &[]);
        let ciphertext = keyring.encrypt("text", &build(&one)).unwrap();
        let result = keyring.decrypt(&ciphertext, &build(&two));
        if one == two {
            prop_assert!(result.is_ok());
        } else {
            prop_assert_eq!(result.unwrap_err(), DecryptError::Authentication);
        }
    }

    // crate-baseline#NFR-5
    #[test]
    fn arbitrary_bytes_never_decrypt_nor_panic(
        start in prop_oneof![Just(vec![]), Just(vec![1]), Just(vec![1, 1]), Just(header_a())],
        rest in vec(any::<u8>(), 0..100),
    ) {
        let bytes = [start, rest].concat();
        match Ciphertext::from_bytes(&bytes) {
            Ok(ciphertext) => check_refused(&ciphertext)?,
            Err(error) => {
                prop_assert_eq!(error, DecryptError::Malformed);
                prop_assert!(bytes.len() < 2);
            }
        }
    }

    // crate-baseline#NFR-5 and encryption#FR-8: only the exact text form is read.
    #[test]
    fn arbitrary_text_is_malformed_or_is_the_text_form(
        text in prop_oneof![any::<String>(), "[A-Za-z0-9_-]{0,120}", "[A-Za-z0-9+/=_-]{0,9}"],
    ) {
        match Ciphertext::from_text(&text) {
            Ok(ciphertext) => {
                prop_assert_eq!(ciphertext.to_text(), text);
                check_refused(&ciphertext)?;
            }
            Err(error) => prop_assert_eq!(error, DecryptError::Malformed),
        }
    }

    // crate-baseline#NFR-5 and keyring#FR-1: only the exact text form is read.
    #[test]
    fn arbitrary_key_text_is_refused_or_is_the_text_form(
        text in prop_oneof![
            any::<String>(),
            "trousseau_key_[A-Za-z0-9_-]{43}",
            "trousseau_key_[A-Za-z0-9+/=_-]{0,50}",
        ],
    ) {
        if let Ok(key) = Key::from_text(&text) {
            let written = key.to_text();
            prop_assert_eq!(written.expose(), text);
        }
    }

    // encryption#AC-5.5
    #[test]
    fn contexts_are_accepted_exactly_within_their_limits(
        usage in 0..300usize,
        record in 0..1100usize,
    ) {
        let result = Context::for_record(vec![b'u'; usage], vec![b'r'; record]);
        let valid = (1..=255).contains(&usage) && (1..=1024).contains(&record);
        prop_assert_eq!(result.is_ok(), valid);
    }
}

/// The header of a ciphertext made under key A.
fn header_a() -> Vec<u8> {
    let ciphertext = keyring(KEY_A, &[])
        .encrypt("", &context("test", None))
        .unwrap();
    ciphertext.as_bytes().iter().copied().take(18).collect()
}

/// Uses a ciphertext that was not made by the library in every possible way.
fn check_refused(ciphertext: &Ciphertext) -> Result<(), TestCaseError> {
    let keyring = keyring(KEY_A, &[]);
    let context = context("test", None);
    let _ = (ciphertext.algorithm(), ciphertext.key_id());
    let _ = format!("{ciphertext:?}");
    prop_assert!(keyring.decrypt(ciphertext, &context).is_err());
    prop_assert!(keyring.decrypt_string(ciphertext, &context).is_err());
    prop_assert!(keyring.reencrypt(ciphertext, &context).is_err());
    Ok(())
}
