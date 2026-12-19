//! The published test vectors of version 1 of the ciphertext and fingerprint
//! formats, through the public API.
//!
//! The encryption vectors need a fixed nonce, so they are in `src/keyring.rs`.

mod common;

use common::{KEY_A, KEY_B, context, usage};
use serde::Deserialize;
use serde_json::Value;
use trousseau::{
    Algorithm, Ciphertext, Context, ContextError, DecryptError, Fingerprint, FingerprintAlgorithm,
    FingerprintError, FingerprintUsage, FingerprintUsageError, Key, KeyError, Keyring,
};

#[derive(Deserialize)]
struct Vectors {
    format_version: u8,
    keys: Vec<KeyVector>,
    valid: Vec<Valid>,
    invalid: Vec<Invalid>,
    invalid_keys: Vec<InvalidKey>,
    invalid_contexts: Vec<InvalidContext>,
    headers: Vec<Header>,
}

#[derive(Deserialize)]
struct KeyVector {
    name: String,
    text: String,
    key_id: String,
}

#[derive(Deserialize)]
struct Valid {
    id: String,
    keyring: Vec<String>,
    usage: String,
    record: Option<String>,
    plaintext: String,
    bytes: String,
    text: String,
}

#[derive(Deserialize)]
struct Invalid {
    id: String,
    error: String,
    keyring: Vec<String>,
    usage: String,
    record: Option<String>,
    read_as: String,
    bytes: Option<String>,
    text: Option<String>,
    key_id: Option<String>,
}

#[derive(Deserialize)]
struct InvalidKey {
    id: String,
    text: String,
}

#[derive(Deserialize)]
struct InvalidContext {
    id: String,
    usage: String,
    record: Option<String>,
}

#[derive(Deserialize)]
struct Header {
    id: String,
    bytes: Option<String>,
    text: Option<String>,
    format_version: Value,
    algorithm: Value,
    key_id: Value,
}

fn vectors() -> Vectors {
    let vectors: Vectors = serde_json::from_str(include_str!("../test-vectors/v1.json")).unwrap();
    assert_eq!(vectors.format_version, 1);
    vectors
}

impl Vectors {
    fn keyring(&self, names: &[String]) -> Keyring {
        let mut texts = names.iter().map(|name| {
            let key = self.keys.iter().find(|key| key.name == *name);
            key.unwrap().text.as_str()
        });
        let current = texts.next().unwrap();
        common::keyring(current, &texts.collect::<Vec<_>>())
    }
}

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|digits| u8::from_str_radix(str::from_utf8(digits).unwrap(), 16).unwrap())
        .collect()
}

/// Reads a vector that has either a binary or a text form.
fn read(bytes: Option<&str>, text: Option<&str>) -> Result<Ciphertext, DecryptError> {
    match (bytes, text) {
        (Some(bytes), None) => Ciphertext::from_bytes(&unhex(bytes)),
        (None, Some(text)) => Ciphertext::from_text(text),
        _ => panic!("a vector has either bytes or text"),
    }
}

/// The name of an error in the vectors, and the key ID it states.
fn describe(error: DecryptError) -> (&'static str, Option<String>) {
    match error {
        DecryptError::UnsupportedVersion => ("unsupported-version", None),
        DecryptError::UnsupportedAlgorithm => ("unsupported-algorithm", None),
        DecryptError::Malformed => ("malformed", None),
        DecryptError::UnknownKey(key_id) => ("unknown-key", Some(key_id.to_string())),
        DecryptError::Authentication => ("authentication", None),
        DecryptError::InvalidText => ("invalid-text", None),
        _ => panic!("an error without a name in the vectors"),
    }
}

/// The identifier of an algorithm in format.md. It is not public in the API.
fn identifier(algorithm: Algorithm) -> u8 {
    match algorithm {
        Algorithm::XChaCha20Poly1305 => 1,
        Algorithm::Xaes256Gcm => 2,
        _ => panic!("an algorithm without an identifier here"),
    }
}

#[test]
fn the_keys_of_the_other_tests_are_those_of_the_vectors() {
    let keys = vectors().keys;
    assert_eq!(keys[0].text, KEY_A);
    assert_eq!(keys[1].text, KEY_B);
}

// encryption#AC-11.4, for the key IDs. The subkeys are in src/key.rs.
#[test]
fn keys_have_their_published_text_and_id() {
    for vector in vectors().keys {
        let key = Key::from_text(&vector.text).unwrap();
        assert_eq!(key.to_text().expose(), vector.text);
        assert_eq!(key.id().to_string(), vector.key_id);
        assert_eq!(key.id().as_bytes().as_slice(), unhex(&vector.key_id));
    }
}

// encryption#AC-9.1
#[test]
fn valid_vectors_decrypt_to_their_plaintext() {
    let vectors = vectors();
    let mut tested = Vec::new();
    for vector in &vectors.valid {
        let keyring = vectors.keyring(&vector.keyring);
        let context = context(&vector.usage, vector.record.as_deref());
        let plaintext = unhex(&vector.plaintext);

        let from_bytes = Ciphertext::from_bytes(&unhex(&vector.bytes)).unwrap();
        let from_text = Ciphertext::from_text(&vector.text).unwrap();
        assert_eq!(from_bytes, from_text, "{}", vector.id);
        assert_eq!(from_bytes.to_text(), vector.text, "{}", vector.id);

        tested.push(from_text.algorithm().unwrap());

        let secret = keyring.decrypt(&from_text, &context).unwrap();
        assert_eq!(secret.expose(), plaintext, "{}", vector.id);

        let string = keyring.decrypt_string(&from_text, &context);
        match str::from_utf8(&plaintext) {
            Ok(text) => assert_eq!(string.unwrap().expose(), text, "{}", vector.id),
            Err(_) => assert_eq!(string.unwrap_err(), DecryptError::InvalidText),
        }
    }
    assert!(tested.contains(&Algorithm::XChaCha20Poly1305));
    assert!(tested.contains(&Algorithm::Xaes256Gcm));
}

// encryption#AC-9.2, and the errors of encryption#FR-6
#[test]
fn invalid_vectors_are_refused_with_their_error() {
    let vectors = vectors();
    assert!(!vectors.invalid.is_empty());
    for vector in &vectors.invalid {
        let keyring = vectors.keyring(&vector.keyring);
        let context = context(&vector.usage, vector.record.as_deref());
        let error = read(vector.bytes.as_deref(), vector.text.as_deref())
            .and_then(|ciphertext| match vector.read_as.as_str() {
                "bytes" => keyring.decrypt(&ciphertext, &context).map(drop),
                "string" => keyring.decrypt_string(&ciphertext, &context).map(drop),
                other => panic!("unknown read_as {other}"),
            })
            .unwrap_err();
        let expected = (vector.error.as_str(), vector.key_id.clone());
        assert_eq!(describe(error), expected, "{}", vector.id);
    }
}

// keyring#AC-1.2
#[test]
fn invalid_keys_are_refused() {
    let vectors = vectors();
    assert!(!vectors.invalid_keys.is_empty());
    for vector in vectors.invalid_keys {
        let error = Key::from_text(&vector.text).unwrap_err();
        assert_eq!(error, KeyError::Malformed, "{}", vector.id);
    }
}

// encryption#AC-5.5
#[test]
fn invalid_contexts_are_refused() {
    let vectors = vectors();
    assert!(!vectors.invalid_contexts.is_empty());
    for vector in vectors.invalid_contexts {
        let error = match &vector.record {
            Some(record) => Context::for_record(&vector.usage, record),
            None => Context::for_usage(&vector.usage),
        }
        .unwrap_err();
        let expected = match vector.id.as_str() {
            "usage-empty" => ContextError::EmptyUsage,
            "usage-256-bytes" | "usage-128-two-byte-characters" => ContextError::UsageTooLong,
            "record-empty" => ContextError::EmptyRecord,
            "record-1025-bytes" | "record-513-two-byte-characters" => ContextError::RecordTooLong,
            other => panic!("unknown vector {other}"),
        };
        assert_eq!(error, expected, "{}", vector.id);
    }
}

// keyring#AC-7.1 and keyring#AC-7.2
#[test]
fn headers_are_read_without_a_key() {
    fn field<T>(result: Result<T, DecryptError>, value: impl FnOnce(T) -> Value) -> Value {
        match result {
            Ok(field) => value(field),
            Err(error) => serde_json::json!({ "error": describe(error).0 }),
        }
    }

    let vectors = vectors();
    assert!(!vectors.headers.is_empty());
    for vector in vectors.headers {
        let read = read(vector.bytes.as_deref(), vector.text.as_deref());
        let id = &vector.id;

        let version = read.as_ref().map(Ciphertext::version).map_err(Clone::clone);
        assert_eq!(field(version, Value::from), vector.format_version, "{id}");

        let algorithm = read
            .as_ref()
            .map_err(Clone::clone)
            .and_then(Ciphertext::algorithm);
        assert_eq!(
            field(algorithm, |algorithm| Value::from(identifier(algorithm))),
            vector.algorithm,
            "{id}"
        );

        let key_id = read
            .as_ref()
            .map_err(Clone::clone)
            .and_then(Ciphertext::key_id);
        assert_eq!(
            field(key_id, |id| Value::from(id.to_string())),
            vector.key_id,
            "{id}"
        );
    }
}

#[derive(Deserialize)]
struct FingerprintVectors {
    fingerprint_version: u8,
    keys: Vec<KeyVector>,
    valid: Vec<ValidFingerprint>,
    invalid: Vec<InvalidFingerprint>,
    invalid_usages: Vec<InvalidUsage>,
}

#[derive(Deserialize)]
struct ValidFingerprint {
    id: String,
    key: String,
    usage: String,
    value: String,
    bytes: String,
    text: String,
}

#[derive(Deserialize)]
struct InvalidFingerprint {
    id: String,
    error: String,
    stated: Option<u8>,
    bytes: Option<String>,
    text: Option<String>,
}

#[derive(Deserialize)]
struct InvalidUsage {
    id: String,
    usage: String,
}

fn fingerprint_vectors() -> FingerprintVectors {
    let json = include_str!("../test-vectors/fingerprints-v1.json");
    let vectors: FingerprintVectors = serde_json::from_str(json).unwrap();
    assert_eq!(vectors.fingerprint_version, 1);
    vectors
}

// fingerprints#AC-8.1
#[test]
fn computed_fingerprints_match_the_vectors() {
    let vectors = fingerprint_vectors();
    assert!(!vectors.valid.is_empty());
    for vector in &vectors.valid {
        let id = &vector.id;
        let key = vectors.keys.iter().find(|key| key.name == vector.key);
        let key = key.unwrap();
        let value = unhex(&vector.value);
        let usage = usage(&vector.usage);

        let keyring = common::keyring(&key.text, &[]);
        let fingerprint = keyring.fingerprint(&value, &usage);
        assert_eq!(
            fingerprint.as_bytes().as_slice(),
            unhex(&vector.bytes),
            "{id}"
        );
        assert_eq!(fingerprint.to_text(), vector.text, "{id}");
        assert!(keyring.fingerprints(&value, &usage).contains(&fingerprint));

        let read = Fingerprint::from_text(&vector.text).unwrap();
        assert_eq!(read, fingerprint, "{id}");
        assert_eq!(read.version(), 1, "{id}");
        assert_eq!(read.algorithm(), FingerprintAlgorithm::HmacSha256, "{id}");
        assert_eq!(read.key_id().to_string(), key.key_id, "{id}");
    }
}

// The errors of fingerprints#FR-5
#[test]
fn invalid_fingerprints_are_refused_with_their_error() {
    let vectors = fingerprint_vectors();
    assert!(!vectors.invalid.is_empty());
    for vector in &vectors.invalid {
        let read = match (&vector.bytes, &vector.text) {
            (Some(bytes), None) => Fingerprint::from_bytes(&unhex(bytes)),
            (None, Some(text)) => Fingerprint::from_text(text),
            _ => panic!("a vector has either bytes or text"),
        };
        let error = match read.unwrap_err() {
            FingerprintError::UnsupportedVersion(version) => ("unsupported-version", Some(version)),
            FingerprintError::UnsupportedAlgorithm(id) => ("unsupported-algorithm", Some(id)),
            FingerprintError::Malformed => ("malformed", None),
            _ => panic!("an error without a name in the vectors"),
        };
        let expected = (vector.error.as_str(), vector.stated);
        assert_eq!(error, expected, "{}", vector.id);
    }
}

// fingerprints#AC-2.3
#[test]
fn invalid_fingerprint_usages_are_refused() {
    let vectors = fingerprint_vectors();
    assert!(!vectors.invalid_usages.is_empty());
    for vector in vectors.invalid_usages {
        let expected = match vector.id.as_str() {
            "usage-empty" => FingerprintUsageError::Empty,
            "usage-256-bytes" | "usage-128-two-byte-characters" => FingerprintUsageError::TooLong,
            other => panic!("unknown vector {other}"),
        };
        let error = FingerprintUsage::new(&vector.usage).unwrap_err();
        assert_eq!(error, expected, "{}", vector.id);
    }
}
