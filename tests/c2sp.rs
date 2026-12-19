//! The crate `xaes-256-gcm` gives the results of the
//! [XAES-256-GCM specification](https://c2sp.org/XAES-256-GCM)
//! (encryption#NFR-1).
//!
//! It is not widely used, so its code was also read in full. The constants here
//! are those of the specification.

use shake::{ExtendableOutput, Shake128, Update, XofReader};
use xaes_256_gcm::Xaes256Gcm;
use xaes_256_gcm::aead::{AeadInOut, KeyInit};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Encrypts, checks that decryption gives the plaintext back, and returns the
/// encrypted content and the tag.
fn seal(key: [u8; 32], nonce: [u8; 24], plaintext: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = Xaes256Gcm::new(&key.into());
    let nonce = nonce.into();

    let mut content = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(&nonce, data, content.as_mut_slice().into())
        .unwrap();
    let sealed = [content.as_slice(), &tag].concat();

    cipher
        .decrypt_inout_detached(&nonce, data, content.as_mut_slice().into(), &tag)
        .unwrap();
    assert_eq!(content, plaintext);
    sealed
}

// encryption#NFR-1. The two keys take the two branches of the derivation.
#[test]
fn single_vectors_match_the_specification() {
    let nonce = *b"ABCDEFGHIJKLMNOPQRSTUVWX";
    for (key, data, expected) in [
        (
            [0x01; 32],
            "",
            "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
        ),
        (
            [0x03; 32],
            "c2sp.org/XAES-256-GCM",
            "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
        ),
    ] {
        let sealed = seal(key, nonce, b"XAES-256-GCM", data.as_bytes());
        assert_eq!(hex(&sealed), expected);
    }
}

// encryption#NFR-1. The inputs come from one SHAKE-128 instance, and another
// hashes the results.
#[test]
fn ten_thousand_random_vectors_match_the_specification() {
    fn read<const N: usize>(random: &mut impl XofReader) -> [u8; N] {
        let mut bytes = [0; N];
        random.read(&mut bytes);
        bytes
    }
    fn read_after_its_length(random: &mut impl XofReader) -> Vec<u8> {
        let [len] = read(random);
        let mut bytes = vec![0; usize::from(len)];
        random.read(&mut bytes);
        bytes
    }

    let mut random = Shake128::default().finalize_xof();
    let mut results = Shake128::default();
    for _ in 0..10_000 {
        let key = read(&mut random);
        let nonce = read(&mut random);
        let plaintext = read_after_its_length(&mut random);
        let data = read_after_its_length(&mut random);
        results.update(&seal(key, nonce, &plaintext, &data));
    }
    let hash: [u8; 32] = read(&mut results.finalize_xof());
    assert_eq!(
        hex(&hash),
        "e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939"
    );
}
