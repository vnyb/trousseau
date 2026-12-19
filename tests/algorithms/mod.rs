//! The encryption algorithms, for the integration tests that run with each.

use trousseau::{Algorithm, Keyring};

use crate::common::key;

/// Every supported algorithm.
pub const ALGORITHMS: [Algorithm; 2] = [Algorithm::XChaCha20Poly1305, Algorithm::Xaes256Gcm];

/// A keyring with `current`, then the `secondary` keys, that encrypts with
/// `algorithm`.
pub fn keyring_with(algorithm: Algorithm, current: &str, secondary: &[&str]) -> Keyring {
    let builder = Keyring::builder(key(current)).algorithm(algorithm);
    secondary
        .iter()
        .fold(builder, |builder, text| builder.secondary(key(text)))
        .build()
        .unwrap()
}
