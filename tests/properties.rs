//! Property tests: round trips, and parsers on arbitrary input.

mod algorithms;
mod common;

use algorithms::{ALGORITHMS, keyring_with};
use common::{KEY_A, KEY_B, context, keyring, usage};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;
use trousseau::{
    Algorithm, Ciphertext, Context, DecryptError, Fingerprint, FingerprintError, FingerprintUsage,
    Key,
};

proptest! {
    // encryption#AC-4.1 and encryption#AC-8.1
    #[test]
    fn any_plaintext_round_trips(
        algorithm in any_algorithm(),
        plaintext in vec(any::<u8>(), 0..300),
        usage in vec(any::<u8>(), 1..=255),
        record in proptest::option::of(vec(any::<u8>(), 1..=1024)),
    ) {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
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
    fn any_string_round_trips(
        algorithm in any_algorithm(),
        plaintext in any::<String>(),
    ) {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        let ciphertext = keyring.encrypt(&plaintext, &context).unwrap();
        let secret = keyring.decrypt_string(&ciphertext, &context).unwrap();
        prop_assert_eq!(secret.expose(), plaintext);
    }

    // encryption#AC-10.1 and encryption#AC-10.5
    #[test]
    fn any_plaintext_survives_reencryption(
        (from, to) in (any_algorithm(), any_algorithm()),
        plaintext in vec(any::<u8>(), 0..300),
    ) {
        let context = context("test", None);
        let old = keyring_with(from, KEY_A, &[]).encrypt(&plaintext, &context).unwrap();
        let renewed = keyring_with(to, KEY_B, &[KEY_A]).reencrypt(&old, &context).unwrap();
        prop_assert_eq!(renewed.algorithm(), Ok(to));
        let secret = keyring(KEY_B, &[]).decrypt(&renewed, &context).unwrap();
        prop_assert_eq!(secret.expose(), plaintext);
    }

    // encryption#FR-5: contexts that differ are never equal.
    #[test]
    fn different_contexts_are_never_equal(
        algorithm in any_algorithm(),
        one in (vec(0..2u8, 1..4), proptest::option::of(vec(0..2u8, 1..4))),
        two in (vec(0..2u8, 1..4), proptest::option::of(vec(0..2u8, 1..4))),
    ) {
        let build = |(usage, record): &(Vec<u8>, Option<Vec<u8>>)| match record {
            Some(record) => Context::for_record(usage, record),
            None => Context::for_usage(usage),
        }
        .unwrap();
        let keyring = keyring_with(algorithm, KEY_A, &[]);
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
        start in prop_oneof![
            Just(vec![]),
            Just(vec![1]),
            Just(vec![1, 1]),
            Just(vec![1, 2]),
            any_algorithm().prop_map(header_a),
        ],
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

    // fingerprints#AC-3.2 and fingerprints#AC-5.1
    #[test]
    fn any_fingerprint_is_read_back_and_found(
        value in vec(any::<u8>(), 0..300),
        usage in vec(any::<u8>(), 1..=255),
    ) {
        let usage = FingerprintUsage::new(usage).unwrap();
        let stored = keyring(KEY_A, &[]).fingerprint(&value, &usage);
        let from_text = Fingerprint::from_text(&stored.to_text()).unwrap();
        let from_bytes = Fingerprint::from_bytes(stored.as_bytes()).unwrap();
        prop_assert_eq!(&from_text, &stored);
        prop_assert_eq!(&from_bytes, &stored);
        prop_assert!(keyring(KEY_B, &[KEY_A]).fingerprints(&value, &usage).contains(&from_text));
    }

    // fingerprints#AC-1.2 and fingerprints#AC-2.2: the results are equal only for the
    // same usage and value. Short inputs often move the boundary between the two.
    #[test]
    fn different_usages_or_values_never_have_the_same_result(
        one in (vec(0..3u8, 1..4), vec(0..3u8, 0..4)),
        two in (vec(0..3u8, 1..4), vec(0..3u8, 0..4)),
    ) {
        let keyring = keyring(KEY_A, &[]);
        let compute = |(usage, value): &(Vec<u8>, Vec<u8>)| {
            keyring.fingerprint(value, &FingerprintUsage::new(usage).unwrap())
        };
        prop_assert_eq!(compute(&one) == compute(&two), one == two);
    }

    // crate-baseline#NFR-5 and fingerprints#FR-5
    #[test]
    fn arbitrary_bytes_are_a_fingerprint_only_with_a_valid_header_and_length(
        start in prop_oneof![Just(vec![]), Just(vec![1]), Just(vec![1, 1])],
        rest in prop_oneof![vec(any::<u8>(), 0..100), vec(any::<u8>(), 48)],
    ) {
        let bytes = [start, rest].concat();
        let expected = match bytes.as_slice() {
            [] | [_] => Err(FingerprintError::Malformed),
            [1, 1, ..] if bytes.len() == 50 => Ok(()),
            [1, 1, ..] => Err(FingerprintError::Malformed),
            [1, algorithm, ..] => Err(FingerprintError::UnsupportedAlgorithm(*algorithm)),
            [version, ..] => Err(FingerprintError::UnsupportedVersion(*version)),
        };
        let read = Fingerprint::from_bytes(&bytes);
        if let Ok(fingerprint) = &read {
            prop_assert_eq!(fingerprint.as_bytes().as_slice(), &bytes);
            let key_id = fingerprint.key_id();
            prop_assert_eq!(key_id.as_bytes().as_slice(), &bytes[2..18]);
            // The library never made it.
            let computed = keyring(KEY_A, &[]).fingerprints("value", &usage("test"));
            prop_assert!(!computed.contains(fingerprint));
        }
        prop_assert_eq!(read.map(drop), expected);
    }

    // crate-baseline#NFR-5 and fingerprints#FR-4: only the exact text form is read.
    #[test]
    fn arbitrary_text_is_refused_or_is_the_text_form_of_a_fingerprint(
        text in prop_oneof![
            any::<String>(),
            "AQ[EFGH][A-Za-z0-9_-]{64}",
            "AQ[EFGH][A-Za-z0-9+/=_-]{0,80}",
        ],
    ) {
        if let Ok(fingerprint) = Fingerprint::from_text(&text) {
            prop_assert_eq!(fingerprint.to_text(), text);
        }
    }

    // fingerprints#AC-2.3
    #[test]
    fn fingerprint_usages_are_accepted_exactly_within_their_limits(len in 0..300usize) {
        let result = FingerprintUsage::new(vec![b'u'; len]);
        prop_assert_eq!(result.is_ok(), (1..=255).contains(&len));
    }
}

fn any_algorithm() -> impl Strategy<Value = Algorithm> {
    select(ALGORITHMS.as_slice())
}

/// The header of a ciphertext made under key A.
fn header_a(algorithm: Algorithm) -> Vec<u8> {
    let ciphertext = keyring_with(algorithm, KEY_A, &[])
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
