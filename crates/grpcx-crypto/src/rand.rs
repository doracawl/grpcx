//! Operating-system randomness for protocol identifiers.

use ring::rand::{SecureRandom, SystemRandom};

/// Fill `out` from the operating system's CSPRNG.
///
/// # Errors
/// [`RandomError`] when the system source fails.
pub fn fill_random(out: &mut [u8]) -> Result<(), RandomError> {
    SystemRandom::new().fill(out).map_err(|_| RandomError)
}

/// The system randomness source failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomError;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_draws_differ() {
        let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
        fill_random(&mut a).unwrap();
        fill_random(&mut b).unwrap();
        assert_ne!(a, b);
    }
}
