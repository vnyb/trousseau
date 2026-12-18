//! Helpers shared by the integration tests.

use trousseau::{Context, FingerprintUsage, Key, Keyring};

/// Fixed, fake keys, which are those of the test vectors.
pub const KEY_A: &str = "trousseau_key_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
pub const KEY_B: &str = "trousseau_key_ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";

pub fn key(text: &str) -> Key {
    Key::from_text(text).unwrap()
}

/// A keyring with `current`, then the `secondary` keys.
pub fn keyring(current: &str, secondary: &[&str]) -> Keyring {
    let builder = Keyring::builder(key(current));
    secondary
        .iter()
        .fold(builder, |builder, text| builder.secondary(key(text)))
        .build()
        .unwrap()
}

pub fn context(usage: &str, record: Option<&str>) -> Context {
    match record {
        Some(record) => Context::for_record(usage, record),
        None => Context::for_usage(usage),
    }
    .unwrap()
}

pub fn usage(text: &str) -> FingerprintUsage {
    FingerprintUsage::new(text).unwrap()
}
