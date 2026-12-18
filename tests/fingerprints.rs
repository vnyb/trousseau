//! The acceptance criteria of `specs/fingerprints/`, through the public API.
//!
//! The one on subkeys (fingerprints#AC-7.1) needs private items: its test is in
//! `src/key.rs`. The one on test vectors is in `vectors.rs`.

mod common;

use std::collections::HashSet;

use base64ct::{Base64UrlUnpadded, Encoding};
use common::{KEY_A, KEY_B, context, key, keyring, usage};
use trousseau::{
    Fingerprint, FingerprintAlgorithm, FingerprintError, FingerprintUsage, FingerprintUsageError,
    Key, Keyring,
};

const VALUE: &str = "user@example.com";

/// Where the result starts, after the version, the algorithm and the key ID.
const RESULT: usize = 18;

fn fingerprint(value: &(impl AsRef<[u8]> + ?Sized), usage_text: &str) -> Fingerprint {
    keyring(KEY_A, &[]).fingerprint(value, &usage(usage_text))
}

fn result(fingerprint: &Fingerprint) -> &[u8] {
    &fingerprint.as_bytes()[RESULT..]
}

// fingerprints#AC-1.1
#[test]
fn keyrings_with_the_same_key_give_the_same_fingerprint() {
    let usage = usage("test");
    let first = keyring(KEY_A, &[]).fingerprint(VALUE, &usage);
    let second = keyring(KEY_A, &[]).fingerprint(VALUE, &usage);
    assert_eq!(first, second);
    assert_eq!(first.as_bytes(), second.as_bytes());
}

// fingerprints#AC-1.2, with more cases in properties.rs
#[test]
fn different_values_have_different_fingerprints() {
    // Nothing is normalised, trimmed or changed in case (fingerprints#FR-1).
    let values = [
        VALUE,
        "user@example.org",
        "User@example.com",
        " user@example.com",
        "user@example.com ",
        "cl\u{e9}",
        "cle\u{301}",
    ];
    let results: HashSet<_> = values
        .iter()
        .map(|value| result(&fingerprint(value, "test")).to_vec())
        .collect();
    assert_eq!(results.len(), values.len());
}

// fingerprints#AC-1.3
#[test]
fn a_fingerprint_uses_only_the_current_key() {
    let usage = usage("test");
    let made = keyring(KEY_B, &[KEY_A]).fingerprint(VALUE, &usage);
    assert_eq!(made, keyring(KEY_B, &[]).fingerprint(VALUE, &usage));

    let other = keyring(KEY_A, &[]).fingerprint(VALUE, &usage);
    assert_ne!(made, other);
    // The results differ, not only the key IDs.
    assert_ne!(result(&made), result(&other));
}

// fingerprints#AC-1.4
#[test]
fn an_empty_value_is_not_a_zero_byte() {
    let empty = fingerprint("", "test");
    assert_eq!(empty, fingerprint(&[], "test"));
    assert_ne!(empty, fingerprint(&[0], "test"));
}

// fingerprints#AC-1.5
#[test]
fn a_string_has_the_fingerprint_of_its_bytes() {
    for text in ["", VALUE, "cl\u{e9}"] {
        let expected = fingerprint(text, "test");
        assert_eq!(fingerprint(text.as_bytes(), "test"), expected);
        assert_eq!(fingerprint(&String::from(text), "test"), expected);
        assert_eq!(fingerprint(&text.as_bytes().to_vec(), "test"), expected);
    }
}

// fingerprints#AC-2.1
#[test]
fn a_value_has_unrelated_results_for_two_usages() {
    let one = fingerprint(VALUE, "one");
    assert_ne!(result(&one), result(&fingerprint(VALUE, "two")));
    // No Unicode normalisation (fingerprints#FR-2).
    let composed = fingerprint(VALUE, "cl\u{e9}");
    let decomposed = fingerprint(VALUE, "cle\u{301}");
    assert_ne!(result(&composed), result(&decomposed));
}

// fingerprints#AC-2.2
#[test]
fn the_boundary_between_usage_and_value_matters() {
    let (one, two) = (fingerprint("c", "ab"), fingerprint("bc", "a"));
    assert_ne!(result(&one), result(&two));
}

// fingerprints#AC-2.3
#[test]
fn usage_limits_are_inclusive() {
    let usage = [b'u'; 256];
    assert!(FingerprintUsage::new(&usage[..1]).is_ok());
    assert!(FingerprintUsage::new(&usage[..255]).is_ok());
    assert_eq!(
        FingerprintUsage::new("").unwrap_err(),
        FingerprintUsageError::Empty
    );
    assert_eq!(
        FingerprintUsage::new(usage).unwrap_err(),
        FingerprintUsageError::TooLong
    );
}

// fingerprints#AC-3.1
#[test]
fn a_search_has_one_fingerprint_for_each_key_and_algorithm() {
    let other = Key::generate().unwrap().to_text();
    let keyring = keyring(KEY_A, &[KEY_B, other.expose()]);
    let found: Vec<_> = keyring
        .fingerprints(VALUE, &usage("test"))
        .iter()
        .map(|fingerprint| (fingerprint.key_id(), fingerprint.algorithm()))
        .collect();

    // HMAC-SHA-256 is the only supported algorithm.
    let expected: HashSet<_> = [KEY_A, KEY_B, other.expose()]
        .map(|text| (key(text).id(), FingerprintAlgorithm::HmacSha256))
        .into();
    assert_eq!(found.len(), expected.len());
    assert_eq!(found.into_iter().collect::<HashSet<_>>(), expected);
}

// fingerprints#AC-3.2
#[test]
fn a_search_finds_a_fingerprint_made_under_another_key() {
    let usage = usage("test");
    let stored = keyring(KEY_A, &[]).fingerprint(VALUE, &usage).to_text();
    let stored = Fingerprint::from_text(&stored).unwrap();

    let rotated = keyring(KEY_B, &[KEY_A]);
    assert!(rotated.fingerprints(VALUE, &usage).contains(&stored));
    // The key can also be newer than the current one.
    let newer = rotated.fingerprint(VALUE, &usage);
    let not_yet_rotated = keyring(KEY_A, &[KEY_B]);
    assert!(not_yet_rotated.fingerprints(VALUE, &usage).contains(&newer));

    assert!(!rotated.fingerprints("other", &usage).contains(&stored));
    let without = keyring(KEY_B, &[]);
    assert!(!without.fingerprints(VALUE, &usage).contains(&stored));
}

// fingerprints#AC-3.3
#[test]
fn a_search_contains_the_fingerprint_to_store() {
    let keyring = keyring(KEY_B, &[KEY_A]);
    let usage = usage("test");
    let mut selected = keyring.fingerprints(VALUE, &usage);
    selected.retain(|fingerprint| {
        fingerprint.key_id() == keyring.current_key_id()
            && fingerprint.algorithm() == FingerprintAlgorithm::default()
    });
    assert_eq!(selected, [keyring.fingerprint(VALUE, &usage)]);
}

// fingerprints#AC-4.1
#[test]
fn a_fingerprint_has_a_fixed_length() {
    for len in [0, 1024 * 1024] {
        let fingerprint = fingerprint(&vec![b'v'; len], "test");
        assert_eq!(fingerprint.as_bytes().len(), 50);
        let text = fingerprint.to_text();
        assert_eq!(text.len(), 67);
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }
}

// fingerprints#AC-4.2
#[test]
fn the_public_fields_are_readable_without_a_key() {
    let stored = keyring(KEY_A, &[KEY_B]).fingerprint(VALUE, &usage("test"));
    let read = Fingerprint::from_text(&stored.to_text()).unwrap();
    assert_eq!(read.version(), 1);
    assert_eq!(read.algorithm(), FingerprintAlgorithm::HmacSha256);
    assert_eq!(read.key_id(), key(KEY_A).id());
}

// fingerprints#AC-5.1
#[test]
fn a_fingerprint_is_read_back_from_its_text_and_bytes() {
    let fingerprint = fingerprint(VALUE, "test");
    for read in [
        Fingerprint::from_text(&fingerprint.to_text()).unwrap(),
        Fingerprint::from_bytes(fingerprint.as_bytes()).unwrap(),
    ] {
        assert_eq!(read, fingerprint);
        assert_eq!(read.as_bytes(), fingerprint.as_bytes());
        assert_eq!(read.key_id(), fingerprint.key_id());
        assert_eq!(read.algorithm(), fingerprint.algorithm());
    }
}

// fingerprints#AC-5.2
#[test]
fn a_truncated_or_extended_fingerprint_is_malformed() {
    let fingerprint = fingerprint(VALUE, "test");
    let (bytes, text) = (fingerprint.as_bytes(), fingerprint.to_text());
    for len in 0..bytes.len() {
        let read = Fingerprint::from_bytes(&bytes[..len]);
        assert_eq!(read.unwrap_err(), FingerprintError::Malformed, "{len}");
    }
    for len in 0..text.len() {
        let read = Fingerprint::from_text(&text[..len]);
        assert_eq!(read.unwrap_err(), FingerprintError::Malformed, "{len}");
    }
    for byte in 0..=u8::MAX {
        let read = Fingerprint::from_bytes(&[bytes.as_slice(), &[byte]].concat());
        assert_eq!(read.unwrap_err(), FingerprintError::Malformed);
        let read = Fingerprint::from_text(&format!("{text}{}", char::from(byte)));
        assert_eq!(read.unwrap_err(), FingerprintError::Malformed);
    }
}

// fingerprints#AC-5.3
#[test]
fn other_unused_bits_or_padding_are_malformed() {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let text = fingerprint(VALUE, "test").to_text();
    let (start, last) = text.split_at(66);
    // The last character has 2 unused bits.
    let position = ALPHABET.find(last).unwrap();
    assert_eq!(position % 4, 0);
    for other in &ALPHABET[position + 1..position + 4]
        .chars()
        .collect::<Vec<_>>()
    {
        let read = Fingerprint::from_text(&format!("{start}{other}"));
        assert_eq!(read.unwrap_err(), FingerprintError::Malformed);
    }
    for padding in ["=", "=="] {
        let read = Fingerprint::from_text(&format!("{text}{padding}"));
        assert_eq!(read.unwrap_err(), FingerprintError::Malformed);
    }
}

// fingerprints#AC-5.4
#[test]
fn an_unsupported_version_comes_before_the_other_errors() {
    for version in (0..=u8::MAX).filter(|version| *version != 1) {
        for len in [2, 18, 49, 50, 51, 1000] {
            // The algorithm is unknown too.
            let mut bytes = vec![0xff; len];
            bytes[0] = version;
            let expected = FingerprintError::UnsupportedVersion(version);
            assert_eq!(Fingerprint::from_bytes(&bytes).unwrap_err(), expected);
            let text = Base64UrlUnpadded::encode_string(&bytes);
            assert_eq!(Fingerprint::from_text(&text).unwrap_err(), expected);
        }
        // Too short to state an algorithm.
        let read = Fingerprint::from_bytes(&[version]);
        assert_eq!(read.unwrap_err(), FingerprintError::Malformed);
    }
}

// fingerprints#AC-5.5
#[test]
fn an_unknown_algorithm_comes_before_a_malformed_length() {
    for algorithm in (0..=u8::MAX).filter(|algorithm| *algorithm != 1) {
        for len in [2, 49, 50, 51] {
            let mut bytes = vec![1; len];
            bytes[1] = algorithm;
            let expected = FingerprintError::UnsupportedAlgorithm(algorithm);
            assert_eq!(Fingerprint::from_bytes(&bytes).unwrap_err(), expected);
        }
    }
}

// fingerprints#AC-6.1
#[test]
fn a_fingerprint_equals_only_itself() {
    let fingerprint = fingerprint(VALUE, "test");
    let read = Fingerprint::from_bytes(fingerprint.as_bytes()).unwrap();
    assert!(fingerprint == read);
    for position in 2..50 {
        for change in 1..=u8::MAX {
            let mut bytes = *fingerprint.as_bytes();
            bytes[position] ^= change;
            let changed = Fingerprint::from_bytes(&bytes).unwrap();
            assert!(fingerprint != changed, "byte {position} changed");
        }
    }
}

// fingerprints#FR-7
#[test]
fn the_same_keyring_encrypts_and_computes_fingerprints() {
    let keyring = keyring(KEY_A, &[]);
    let context = context("test", None);
    let before = keyring.fingerprint(VALUE, &usage("test"));
    let ciphertext = keyring.encrypt(VALUE, &context).unwrap();
    let secret = keyring.decrypt_string(&ciphertext, &context).unwrap();
    assert_eq!(secret.expose(), VALUE);
    assert_eq!(keyring.fingerprint(VALUE, &usage("test")), before);
    assert_eq!(Ok(before.key_id()), ciphertext.key_id());
}

// fingerprints#AC-10.1
#[test]
fn the_default_algorithm_is_hmac_sha_256() {
    let fingerprint = fingerprint(VALUE, "test");
    assert_eq!(fingerprint.algorithm(), FingerprintAlgorithm::HmacSha256);
    assert_eq!(fingerprint.as_bytes()[1], 0x01);
}

// fingerprints#AC-10.2: cannot fail while there is a single algorithm. Once there
// is another, choose one that is not the default here.
#[test]
fn the_chosen_algorithm_is_used() {
    let keyring = Keyring::builder(key(KEY_A))
        .fingerprint_algorithm(FingerprintAlgorithm::HmacSha256)
        .build()
        .unwrap();
    let fingerprint = keyring.fingerprint(VALUE, &usage("test"));
    assert_eq!(fingerprint.algorithm(), FingerprintAlgorithm::HmacSha256);
}
