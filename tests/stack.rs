//! The stack is erased after each computation on secrets
//! (crate-baseline#NFR-4).
//!
//! Linux lets a process read its own memory as a file, without unsafe code.
#![cfg(target_os = "linux")]

mod common;

use std::fs::File;
use std::hint::black_box;
use std::os::unix::fs::FileExt;

use common::{KEY_A, KEY_B, context, key, keyring, usage};
use trousseau::{DecryptError, Key, KeyError, Keyring};

const KIB: usize = 1024;

/// The length that the library erases.
const ERASED: usize = 64 * KIB;

/// Room for the frames between this test and the erasure, and for those that read
/// the stack. Their content is not checked.
const FRAMES: usize = 4 * KIB;

const PAINT: u8 = 0xa5;

/// Fills the stack below the caller with a value that erasure must replace.
/// Without it, a stack never used before would look erased.
#[inline(never)]
fn paint_stack() {
    // Without this variable, the array would be a constant outside the stack.
    let paint = [PAINT; 128 * KIB];
    black_box(&paint);
}

/// Checks the stack that `operation` used, from the same thread, so that nothing
/// has to wait for it and a panic is a plain failure.
#[track_caller]
#[inline(never)]
fn assert_stack_erased(operation: impl FnOnce()) {
    let memory = File::open("/proc/self/mem").unwrap();
    let mut stack = vec![0; FRAMES + ERASED + 8 * KIB];
    let marker = 0u8;
    let address = (&raw const *black_box(&marker)).addr();
    let start = u64::try_from(address.checked_sub(stack.len()).unwrap()).unwrap();

    paint_stack();
    operation();
    memory.read_exact_at(&mut stack, start).unwrap();

    // The stack grows downwards: from here, offsets are distances from the marker.
    stack.reverse();
    let not_erased = stack[FRAMES..ERASED].iter().position(|byte| *byte != 0);
    assert_eq!(not_erased, None, "the stack is not erased");
    // The operation went no deeper than what is erased, to within `FRAMES`.
    let used = stack[FRAMES + ERASED..].iter().position(|b| *b != PAINT);
    assert_eq!(used, None, "the operation used more stack than is erased");
}

#[test]
fn key_operations_erase_the_stack() {
    let (a, b) = (key(KEY_A), key(KEY_B));
    assert_stack_erased(|| drop(Key::generate().unwrap()));
    assert_stack_erased(|| drop(Key::from_text(KEY_A).unwrap()));
    // The last character is not valid: the rest of the key was decoded.
    let invalid = KEY_A.replace("Hh8", "Hh9");
    assert_stack_erased(|| {
        assert_eq!(Key::from_text(&invalid).unwrap_err(), KeyError::Malformed);
    });
    assert_stack_erased(|| drop(a.to_text()));
    assert_stack_erased(|| {
        black_box(a.id());
    });
    assert_stack_erased(|| drop(Keyring::builder(b).build().unwrap()));
}

#[test]
fn keyring_operations_erase_the_stack() {
    let (old, new) = (keyring(KEY_A, &[]), keyring(KEY_B, &[KEY_A]));
    let (right, wrong) = (context("test", None), context("other", None));
    let text = old.encrypt("not a real secret", &right).unwrap();
    let not_text = old.encrypt(b"not a real secret \xff", &right).unwrap();

    assert_stack_erased(|| drop(old.encrypt("not a real secret", &right).unwrap()));
    assert_stack_erased(|| drop(old.decrypt(&text, &right).unwrap()));
    assert_stack_erased(|| {
        let error = old.decrypt(&text, &wrong).unwrap_err();
        assert_eq!(error, DecryptError::Authentication);
    });
    assert_stack_erased(|| drop(old.decrypt_string(&text, &right).unwrap()));
    assert_stack_erased(|| {
        let error = old.decrypt_string(&not_text, &right).unwrap_err();
        assert_eq!(error, DecryptError::InvalidText);
    });
    assert_stack_erased(|| drop(new.reencrypt(&text, &right).unwrap()));
}

#[test]
fn fingerprint_operations_erase_the_stack() {
    let keyring = keyring(KEY_B, &[KEY_A]);
    let usage = usage("test");
    // Shorter and longer than one block of the hash function.
    for value in [
        "not a real value".to_owned(),
        "not a real value".repeat(100),
    ] {
        assert_stack_erased(|| {
            black_box(keyring.fingerprint(&value, &usage));
        });
        assert_stack_erased(|| {
            black_box(keyring.fingerprints(&value, &usage));
        });
    }
}
