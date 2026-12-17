//! The operating system's random source.
//!
//! Functions that need random bytes have a private variant that takes the source
//! as a closure, so that only the tests of this crate can replace it.

/// The random source failed.
#[derive(Debug)]
pub(crate) struct RandomSourceFailed;

/// Fills `destination` from the operating system's random source.
pub(crate) fn fill(destination: &mut [u8]) -> Result<(), RandomSourceFailed> {
    getrandom::fill(destination).map_err(|_| RandomSourceFailed)
}
