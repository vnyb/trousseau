//! The acceptance criteria of `specs/`, through the public API.
//!
//! The criteria on a failing random source (keyring#AC-1.3, encryption#AC-3.3),
//! on subkeys (encryption#AC-11.4) and on the longest data (encryption#AC-3.5,
//! encryption#AC-6.8) need private items: their tests are in `src/key.rs`,
//! `src/keyring.rs` and `src/aead.rs`. Those on test vectors are in
//! `vectors.rs`, and those on fingerprints in `fingerprints.rs`.

mod algorithms;
mod common;

use std::collections::HashSet;
use std::error::Error;

use algorithms::{ALGORITHMS, keyring_with};
use base64ct::{Base64UrlUnpadded, Encoding};
use common::{KEY_A, KEY_B, context, key, keyring, usage};
use trousseau::{
    Algorithm, Ciphertext, Context, ContextError, DecryptError, Key, KeyError, Keyring,
    KeyringError, ReencryptError,
};

const SECRET: &str = "not a real secret";

/// Enough random values for their checks never to fail by chance: the probability
/// that a given byte is the same in all of them is 2^-504.
const SAMPLES: usize = 64;

/// Checks that the values all differ, and that each of their bytes varies.
#[track_caller]
fn assert_random(values: &[Vec<u8>], len: usize) {
    assert_eq!(values.len(), SAMPLES);
    assert!(values.iter().all(|value| value.len() == len));
    assert_eq!(values.iter().collect::<HashSet<_>>().len(), SAMPLES);
    for position in 0..len {
        assert!(
            values.iter().any(|v| v[position] != values[0][position]),
            "byte {position} never varies"
        );
    }
}

fn nonce(ciphertext: &Ciphertext) -> Vec<u8> {
    ciphertext.as_bytes()[18..42].to_vec()
}

// keyring#AC-1.1
#[test]
fn a_generated_key_is_read_back_from_its_text() {
    let key = Key::generate().unwrap();
    let text = key.to_text();
    let read = Key::from_text(text.expose()).unwrap();
    assert_eq!(read.to_text().expose(), text.expose());
    assert_eq!(read.id(), key.id());
    assert_ne!(Key::generate().unwrap().id(), key.id());
}

// keyring#FR-1
#[test]
fn every_byte_of_a_generated_key_is_random() {
    let keys: Vec<_> = (0..SAMPLES)
        .map(|_| {
            let text = Key::generate().unwrap().to_text();
            let encoded = text.expose().strip_prefix("trousseau_key_").unwrap();
            Base64UrlUnpadded::decode_vec(encoded).unwrap()
        })
        .collect();
    assert_random(&keys, 32);
}

// keyring#AC-1.2, with more cases in vectors.rs
#[test]
fn a_key_text_with_one_character_removed_or_added_is_refused() {
    for text in [
        &KEY_A[..KEY_A.len() - 1],
        &format!("{KEY_A}A"),
        &format!(" {KEY_A}"),
    ] {
        assert_eq!(Key::from_text(text).unwrap_err(), KeyError::Malformed);
    }
}

// keyring#AC-2.1
#[test]
fn the_current_key_repeated_as_a_secondary_key_is_refused() {
    let result = Keyring::builder(key(KEY_A))
        .secondary(key(KEY_B))
        .secondary(key(KEY_A))
        .build();
    assert_eq!(result.unwrap_err(), KeyringError::DuplicateKey);
}

// keyring#AC-2.2
#[test]
fn a_secondary_key_given_twice_is_refused() {
    let result = Keyring::builder(key(KEY_A))
        .secondary(key(KEY_B))
        .secondary(key(KEY_B))
        .build();
    assert_eq!(result.unwrap_err(), KeyringError::DuplicateKey);
}

// keyring#FR-2
#[test]
fn the_order_of_secondary_keys_has_no_effect() {
    let context = context("test", None);
    let other = Key::generate().unwrap().to_text();
    let secondary = [KEY_B, other.expose()];
    let ciphertexts = secondary.map(|text| keyring(text, &[]).encrypt(SECRET, &context).unwrap());

    let [first, second] = secondary;
    for keyring in [
        keyring(KEY_A, &[first, second]),
        keyring(KEY_A, &[second, first]),
    ] {
        assert_eq!(keyring.current_key_id(), key(KEY_A).id());
        assert_eq!(
            keyring.key_ids().collect::<HashSet<_>>(),
            HashSet::from([KEY_A, first, second].map(|text| key(text).id()))
        );
        for ciphertext in &ciphertexts {
            let secret = keyring.decrypt(ciphertext, &context).unwrap();
            assert_eq!(secret.expose(), SECRET.as_bytes());
        }
    }
}

// encryption#AC-3.1
#[test]
fn encryption_uses_only_the_current_key() {
    let context = context("test", None);
    let ciphertext = keyring(KEY_B, &[KEY_A]).encrypt(SECRET, &context).unwrap();

    let secret = keyring(KEY_B, &[]).decrypt(&ciphertext, &context).unwrap();
    assert_eq!(secret.expose(), SECRET.as_bytes());
    assert_eq!(
        keyring(KEY_A, &[])
            .decrypt(&ciphertext, &context)
            .unwrap_err(),
        DecryptError::UnknownKey(key(KEY_B).id())
    );
}

// encryption#AC-3.2
#[test]
fn encrypting_twice_gives_different_ciphertexts() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        let first = keyring.encrypt(SECRET, &context).unwrap();
        let second = keyring.encrypt(SECRET, &context).unwrap();
        assert_ne!(first, second);
        // The nonces differ, not only the result.
        assert_ne!(first.as_bytes()[18..42], second.as_bytes()[18..42]);
    }
}

// encryption#FR-3 and encryption#AC-3.2
#[test]
fn every_byte_of_an_encryption_nonce_is_random() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        let nonces: Vec<_> = (0..SAMPLES)
            .map(|_| nonce(&keyring.encrypt(SECRET, &context).unwrap()))
            .collect();
        assert_random(&nonces, 24);
    }
}

// encryption#AC-3.4
#[test]
fn a_plaintext_of_16_mib_round_trips() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        let plaintext: Vec<u8> = (0..=u8::MAX).cycle().take(16 * 1024 * 1024).collect();
        let ciphertext = keyring.encrypt(&plaintext, &context).unwrap();
        let secret = keyring.decrypt(&ciphertext, &context).unwrap();
        assert!(secret.expose() == plaintext);
    }
}

// encryption#AC-4.1, with more cases in properties.rs
#[test]
fn bytes_and_strings_round_trip() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        for plaintext in ["", SECRET, "clé"] {
            let ciphertext = keyring.encrypt(plaintext, &context).unwrap();
            let bytes = keyring.decrypt(&ciphertext, &context).unwrap();
            assert_eq!(bytes.expose(), plaintext.as_bytes());
            let text = keyring.decrypt_string(&ciphertext, &context).unwrap();
            assert_eq!(text.expose(), plaintext);
        }
    }
}

// encryption#FR-3: anything that can be borrowed as bytes is accepted. Owned
// values are not: see the documentation of `Keyring::encrypt`.
#[test]
fn every_kind_of_reference_is_encrypted() {
    let keyring = keyring(KEY_A, &[]);
    let context = context("test", None);
    let (string, bytes) = (String::from("text"), b"text".to_vec());
    for ciphertext in [
        keyring.encrypt("text", &context),
        keyring.encrypt(&string, &context),
        keyring.encrypt(string.as_str(), &context),
        keyring.encrypt(b"text", &context),
        keyring.encrypt(&[0x74, 0x65, 0x78, 0x74], &context),
        keyring.encrypt(&bytes, &context),
        keyring.encrypt(bytes.as_slice(), &context),
    ] {
        let secret = keyring.decrypt(&ciphertext.unwrap(), &context).unwrap();
        assert_eq!(secret.expose(), b"text");
    }
}

// encryption#AC-4.2
#[test]
fn a_secondary_key_decrypts() {
    let context = context("test", None);
    let ciphertext = keyring(KEY_B, &[]).encrypt(SECRET, &context).unwrap();
    let secret = keyring(KEY_A, &[KEY_B])
        .decrypt(&ciphertext, &context)
        .unwrap();
    assert_eq!(secret.expose(), SECRET.as_bytes());
}

// encryption#AC-4.4
#[test]
fn a_keyring_decrypts_the_ciphertexts_of_every_algorithm() {
    let context = context("test", None);
    let keyrings = ALGORITHMS.map(|algorithm| keyring_with(algorithm, KEY_A, &[]));
    for (encrypting, algorithm) in keyrings.iter().zip(ALGORITHMS) {
        let ciphertext = encrypting.encrypt(SECRET, &context).unwrap();
        assert_eq!(ciphertext.algorithm(), Ok(algorithm));
        for decrypting in &keyrings {
            let secret = decrypting.decrypt(&ciphertext, &context).unwrap();
            assert_eq!(secret.expose(), SECRET.as_bytes());
        }
    }
}

// encryption#AC-4.5
#[test]
fn a_ciphertext_that_states_another_algorithm_fails_authentication() {
    let context = context("test", None);
    let [xchacha, xaes] = ALGORITHMS;
    for (algorithm, stated, identifier) in [(xchacha, xaes, 0x02), (xaes, xchacha, 0x01)] {
        for plaintext in ["", SECRET] {
            let keyring = keyring_with(algorithm, KEY_A, &[]);
            let ciphertext = keyring.encrypt(plaintext, &context).unwrap();
            let mut bytes = ciphertext.as_bytes().to_vec();
            bytes[1] = identifier;
            let altered = Ciphertext::from_bytes(&bytes).unwrap();
            assert_eq!(altered.algorithm(), Ok(stated));
            assert_eq!(
                keyring.decrypt(&altered, &context).unwrap_err(),
                DecryptError::Authentication
            );
        }
    }
}

// encryption#AC-4.3
#[test]
fn changed_truncated_or_extended_bytes_do_not_decrypt() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        let original = keyring.encrypt(SECRET, &context).unwrap();
        let original = original.as_bytes();
        let refused = |bytes: &[u8]| {
            Ciphertext::from_bytes(bytes)
                .and_then(|ciphertext| keyring.decrypt(&ciphertext, &context))
                .is_err()
        };
        assert!(!refused(original));

        for position in 0..original.len() {
            for change in 1..=u8::MAX {
                let mut bytes = original.to_vec();
                bytes[position] ^= change;
                assert!(refused(&bytes), "byte {position} changed by {change}");
            }
            assert!(refused(&original[..position]), "truncated to {position}");
        }
        for byte in 0..=u8::MAX {
            assert!(refused(&[original, &[byte]].concat()));
            assert!(refused(&[&[byte], original].concat()));
        }
    }
}

// encryption#AC-4.3
#[test]
fn changed_truncated_or_extended_text_does_not_decrypt() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        // The three possible lengths of the last block.
        for plaintext in ["", "a", "ab"] {
            let original = keyring.encrypt(plaintext, &context).unwrap().to_text();
            let refused = |text: &str| {
                Ciphertext::from_text(text)
                    .and_then(|ciphertext| keyring.decrypt(&ciphertext, &context))
                    .is_err()
            };
            assert!(!refused(&original));

            for (position, current) in original.char_indices() {
                for character in (0..=0x7f).map(char::from).filter(|c| *c != current) {
                    let mut text = original.clone();
                    text.replace_range(position..=position, &character.to_string());
                    assert!(refused(&text), "character {position} set to {character:?}");
                }
                assert!(refused(&original[..position]), "truncated to {position}");
            }
            for character in (0..=0x7f).map(char::from) {
                assert!(refused(&format!("{original}{character}")));
                assert!(refused(&format!("{character}{original}")));
            }
        }
    }
}

#[track_caller]
fn assert_context_refused(encrypted_for: &Context, decrypted_for: &Context) {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let error = keyring
            .encrypt(SECRET, encrypted_for)
            .map(|ciphertext| keyring.decrypt(&ciphertext, decrypted_for).err());
        assert_eq!(error, Ok(Some(DecryptError::Authentication)));
    }
}

// encryption#AC-5.1
#[test]
fn another_usage_is_refused() {
    assert_context_refused(&context("one", None), &context("two", None));
    assert_context_refused(&context("one", Some("r")), &context("two", Some("r")));
}

// encryption#AC-5.2
#[test]
fn another_record_or_none_is_refused() {
    assert_context_refused(&context("test", Some("1")), &context("test", Some("2")));
    assert_context_refused(&context("test", Some("1")), &context("test", None));
}

// encryption#AC-5.3
#[test]
fn the_boundary_between_usage_and_record_matters() {
    assert_context_refused(&context("ab", Some("c")), &context("a", Some("bc")));
}

// encryption#AC-5.4
#[test]
fn an_added_record_is_refused() {
    assert_context_refused(&context("test", None), &context("test", Some("1")));
}

// encryption#FR-5: no Unicode normalisation.
#[test]
fn equivalent_unicode_texts_are_different_contexts() {
    assert_context_refused(&context("cl\u{e9}", None), &context("cle\u{301}", None));
}

// encryption#AC-5.5
#[test]
fn context_limits_are_inclusive() {
    let (usage, record) = ([b'u'; 256], [b'r'; 1025]);
    assert!(Context::for_record(&usage[..255], &record[..1024]).is_ok());
    assert!(Context::for_record([0], [0]).is_ok());
    assert!(Context::for_usage(&usage[..255]).is_ok());

    for (usage, record, error) in [
        (&usage[..0], &record[..1], ContextError::EmptyUsage),
        (&usage[..256], &record[..1], ContextError::UsageTooLong),
        (&usage[..1], &record[..0], ContextError::EmptyRecord),
        (&usage[..1], &record[..1025], ContextError::RecordTooLong),
    ] {
        assert_eq!(Context::for_record(usage, record).unwrap_err(), error);
    }
    assert_eq!(
        Context::for_usage("").unwrap_err(),
        ContextError::EmptyUsage
    );
    assert_eq!(
        Context::for_usage(usage).unwrap_err(),
        ContextError::UsageTooLong
    );
}

/// Encrypts under key A, changes the binary form, then decrypts it. Checks that the
/// error is the same with every algorithm.
fn decrypt_changed(keyring: &Keyring, change: impl Fn(&mut Vec<u8>)) -> DecryptError {
    let context = context("test", None);
    let [first, second] = ALGORITHMS.map(|algorithm| {
        let ciphertext = keyring_with(algorithm, KEY_A, &[])
            .encrypt("", &context)
            .unwrap();
        let mut bytes = ciphertext.as_bytes().to_vec();
        change(&mut bytes);
        let ciphertext = Ciphertext::from_bytes(&bytes).unwrap();
        keyring.decrypt(&ciphertext, &context).unwrap_err()
    });
    assert_eq!(first, second);
    first
}

// encryption#AC-6.1
#[test]
fn an_unknown_key_is_reported_with_its_id() {
    let error = decrypt_changed(&keyring(KEY_B, &[]), |_| ());
    assert_eq!(error, DecryptError::UnknownKey(key(KEY_A).id()));
    assert_eq!(
        error.to_string(),
        "unknown key eec80030debc29a549d6841c1caa16cd"
    );
}

// encryption#AC-6.2
#[test]
fn altered_content_fails_authentication() {
    let error = decrypt_changed(&keyring(KEY_A, &[]), |bytes| bytes[57] ^= 1);
    assert_eq!(error, DecryptError::Authentication);
}

// encryption#AC-6.3 and encryption#AC-11.3
#[test]
fn an_unknown_algorithm_comes_before_an_unknown_key() {
    for keyring in [keyring(KEY_A, &[]), keyring(KEY_B, &[])] {
        let error = decrypt_changed(&keyring, |bytes| bytes[1] = 0xff);
        assert_eq!(error, DecryptError::UnsupportedAlgorithm);
    }
}

// encryption#AC-6.4
#[test]
fn an_unsupported_version_comes_before_an_unknown_algorithm() {
    let error = decrypt_changed(&keyring(KEY_A, &[]), |bytes| {
        bytes[0] = 0x02;
        bytes[1] = 0xff;
    });
    assert_eq!(error, DecryptError::UnsupportedVersion);
}

// encryption#AC-6.5 and encryption#AC-6.6
#[test]
fn a_length_too_short_is_malformed_even_with_an_unknown_key() {
    for keyring in [keyring(KEY_A, &[]), keyring(KEY_B, &[])] {
        let error = decrypt_changed(&keyring, |bytes| {
            bytes.pop();
        });
        assert_eq!(error, DecryptError::Malformed);
    }
}

// encryption#AC-6.7
#[test]
fn bytes_that_are_not_text_are_not_returned_as_a_string() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        let ciphertext = keyring.encrypt(b"visible \xff", &context).unwrap();
        let error = keyring.decrypt_string(&ciphertext, &context).unwrap_err();
        assert_eq!(error, DecryptError::InvalidText);
        assert_eq!(format!("{error:?}"), "InvalidText");
        assert_eq!(error.to_string(), "the plaintext is not valid text");
        assert!(error.source().is_none());
    }
}

// keyring#AC-7.1 and keyring#AC-7.2
#[test]
fn the_header_is_readable_without_a_key() {
    for algorithm in ALGORITHMS {
        let ciphertext = keyring_with(algorithm, KEY_A, &[KEY_B])
            .encrypt(SECRET, &context("test", None))
            .unwrap();
        let read = Ciphertext::from_text(&ciphertext.to_text()).unwrap();
        assert_eq!(read.version(), 1);
        assert_eq!(read.algorithm(), Ok(algorithm));
        assert_eq!(read.key_id(), Ok(key(KEY_A).id()));
    }
}

// keyring#FR-7
#[test]
fn a_keyring_lists_its_key_ids() {
    let keyring = keyring(KEY_B, &[KEY_A]);
    let (a, b) = (key(KEY_A).id(), key(KEY_B).id());
    assert_eq!(keyring.current_key_id(), b);
    let mut ids: Vec<_> = keyring.key_ids().collect();
    ids.sort();
    assert_eq!(ids, [b, a]);
}

// encryption#AC-8.1
#[test]
fn a_ciphertext_is_read_back_from_its_text_and_bytes() {
    let ciphertext = keyring(KEY_A, &[])
        .encrypt(SECRET, &context("test", None))
        .unwrap();
    let text = ciphertext.to_text();
    assert!(
        text.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_eq!(Ciphertext::from_text(&text).unwrap(), ciphertext);
    assert_eq!(
        Ciphertext::from_bytes(ciphertext.as_bytes()).unwrap(),
        ciphertext
    );
}

// encryption#AC-8.2
#[test]
fn other_unused_bits_or_padding_are_malformed() {
    // 2 and 3 characters in the last block: 4 and 2 unused bits.
    for (text, others) in [
        ("AQE", &["AQF", "AQG", "AQH", "AQE="][..]),
        (
            "AQEBAQ",
            &["AQEBAR", "AQEBAY", "AQEBAf", "AQEBAQ=", "AQEBAQ=="],
        ),
    ] {
        assert_eq!(Ciphertext::from_text(text).unwrap().to_text(), text);
        for other in others {
            assert_eq!(
                Ciphertext::from_text(other).unwrap_err(),
                DecryptError::Malformed
            );
        }
    }
}

// encryption#AC-10.1
#[test]
fn reencryption_moves_a_ciphertext_to_the_current_key() {
    let context = context("api-token", Some("user-42"));
    let old = keyring(KEY_A, &[]).encrypt(SECRET, &context).unwrap();
    let renewed = keyring(KEY_B, &[KEY_A]).reencrypt(&old, &context).unwrap();
    let secret = keyring(KEY_B, &[]).decrypt(&renewed, &context).unwrap();
    assert_eq!(secret.expose(), SECRET.as_bytes());
}

// encryption#AC-10.2
#[test]
fn reencryption_under_the_same_key_gives_a_new_ciphertext() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        let old = keyring.encrypt(SECRET, &context).unwrap();
        let renewed = keyring.reencrypt(&old, &context).unwrap();
        assert_ne!(renewed, old);
        let secret = keyring.decrypt(&renewed, &context).unwrap();
        assert_eq!(secret.expose(), SECRET.as_bytes());
    }
}

// encryption#FR-3 and encryption#AC-10.2
#[test]
fn every_byte_of_a_reencryption_nonce_is_random() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        let old = keyring.encrypt(SECRET, &context).unwrap();
        let nonces: Vec<_> = (0..SAMPLES)
            .map(|_| nonce(&keyring.reencrypt(&old, &context).unwrap()))
            .collect();
        assert_random(&nonces, 24);
    }
}

// encryption#AC-10.3
#[test]
fn reencryption_refuses_altered_data_and_another_context() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let usage = context("test", None);
        let ciphertext = keyring.encrypt(SECRET, &usage).unwrap();
        let mut altered = ciphertext.as_bytes().to_vec();
        altered[42] ^= 1;
        let altered = Ciphertext::from_bytes(&altered).unwrap();

        for (ciphertext, context) in [(&altered, usage), (&ciphertext, context("other", None))] {
            assert_eq!(
                keyring.reencrypt(ciphertext, &context).unwrap_err(),
                ReencryptError::Decrypt(DecryptError::Authentication)
            );
        }
    }
}

// encryption#AC-10.4
#[test]
fn reencryption_reports_an_unknown_key_with_its_id() {
    let context = context("test", None);
    let ciphertext = keyring(KEY_A, &[]).encrypt(SECRET, &context).unwrap();
    let error = keyring(KEY_B, &[])
        .reencrypt(&ciphertext, &context)
        .unwrap_err();
    let cause = DecryptError::UnknownKey(key(KEY_A).id());
    assert_eq!(error, ReencryptError::Decrypt(cause.clone()));
    assert_eq!(error.source().unwrap().to_string(), cause.to_string());
}

// encryption#FR-10: invalid text is not an error of re-encryption.
#[test]
fn reencryption_accepts_bytes_that_are_not_text() {
    for algorithm in ALGORITHMS {
        let keyring = keyring_with(algorithm, KEY_A, &[]);
        let context = context("test", None);
        let ciphertext = keyring.encrypt(&[0xff], &context).unwrap();
        let renewed = keyring.reencrypt(&ciphertext, &context).unwrap();
        assert_eq!(
            keyring.decrypt(&renewed, &context).unwrap().expose(),
            [0xff]
        );
    }
}

// encryption#AC-10.5
#[test]
fn reencryption_uses_the_algorithm_of_the_keyring() {
    let context = context("test", None);
    let [xchacha, xaes] = ALGORITHMS;
    for (old, new) in [(xchacha, xaes), (xaes, xchacha)] {
        let ciphertext = keyring_with(old, KEY_A, &[])
            .encrypt(SECRET, &context)
            .unwrap();
        assert_eq!(ciphertext.algorithm(), Ok(old));

        let keyring = keyring_with(new, KEY_A, &[]);
        let renewed = keyring.reencrypt(&ciphertext, &context).unwrap();
        assert_eq!(renewed.algorithm(), Ok(new));
        let secret = keyring.decrypt(&renewed, &context).unwrap();
        assert_eq!(secret.expose(), SECRET.as_bytes());
    }
}

// encryption#AC-11.1
#[test]
fn the_default_algorithm_is_xchacha20_poly1305() {
    let ciphertext = keyring(KEY_A, &[])
        .encrypt(SECRET, &context("test", None))
        .unwrap();
    assert_eq!(ciphertext.algorithm(), Ok(Algorithm::XChaCha20Poly1305));
    assert_eq!(ciphertext.as_bytes()[1], 0x01);
}

// encryption#AC-11.2
#[test]
fn the_chosen_algorithm_is_used() {
    for (algorithm, identifier) in [
        (Algorithm::XChaCha20Poly1305, 0x01),
        (Algorithm::Xaes256Gcm, 0x02),
    ] {
        let keyring = Keyring::builder(key(KEY_A))
            .algorithm(algorithm)
            .build()
            .unwrap();
        let ciphertext = keyring.encrypt(SECRET, &context("test", None)).unwrap();
        assert_eq!(ciphertext.algorithm(), Ok(algorithm));
        assert_eq!(ciphertext.as_bytes()[1], identifier);
    }
}

// keyring#NFR-9
#[test]
fn a_keyring_is_shared_between_threads() {
    let keyring = keyring(KEY_A, &[]);
    let context = context("test", None);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let ciphertext = keyring.encrypt(SECRET, &context).unwrap();
                let secret = keyring.decrypt(&ciphertext, &context).unwrap();
                assert_eq!(secret.expose(), SECRET.as_bytes());
            });
        }
    });
}

// crate-baseline#NFR-4: erasing the stack must not overflow it, even on a
// thread with 128 KiB, the default of musl.
#[test]
fn every_operation_works_on_a_small_stack() {
    let operations = || {
        let text = Key::generate().unwrap().to_text();
        let context = context("test", None);
        let plaintext = "a".repeat(256 * 1024);
        for algorithm in ALGORITHMS {
            let keyring = keyring_with(algorithm, text.expose(), &[]);
            let ciphertext = keyring.encrypt(&plaintext, &context).unwrap();
            let renewed = keyring.reencrypt(&ciphertext, &context).unwrap();
            let secret = keyring.decrypt_string(&renewed, &context).unwrap();
            assert!(secret.expose() == plaintext);
        }
        let keyring = keyring(text.expose(), &[]);
        let usage = usage("test");
        let stored = keyring.fingerprint(&plaintext, &usage);
        assert!(keyring.fingerprints(&plaintext, &usage).contains(&stored));
    };
    std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(operations)
        .unwrap()
        .join()
        .unwrap();
}

// encryption#NFR-10: the lookup is a map lookup. This checks that it finds
// every key.
#[test]
fn every_key_of_a_large_keyring_decrypts() {
    let context = context("test", None);
    let mut builder = Keyring::builder(key(KEY_A));
    let mut ciphertexts = Vec::new();
    for _ in 0..500 {
        let new = Key::generate().unwrap();
        let copy = Key::from_text(new.to_text().expose()).unwrap();
        let single = Keyring::builder(copy).build().unwrap();
        ciphertexts.push(single.encrypt(SECRET, &context).unwrap());
        builder = builder.secondary(new);
    }
    let keyring = builder.build().unwrap();
    assert_eq!(keyring.key_ids().count(), 501);
    for ciphertext in &ciphertexts {
        let secret = keyring.decrypt(ciphertext, &context).unwrap();
        assert_eq!(secret.expose(), SECRET.as_bytes());
    }
}
