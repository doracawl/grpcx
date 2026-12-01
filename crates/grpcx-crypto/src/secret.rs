//! Secret bytes that are overwritten when they go out of scope.

use core::sync::atomic::{Ordering, compiler_fence};

/// Overwrite `bytes` with zeros in a way the optimiser keeps.
pub(crate) fn zero(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusive reference to a byte
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// A 32-byte secret, zeroed on drop. Not `Clone`: every copy is an
/// explicit [`Self::from_bytes`] of [`Self::expose`].
pub struct Secret32([u8; 32]);

impl Secret32 {
    /// Wrap 32 secret bytes. The caller zeroes its own copy.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the secret bytes.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn expose_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }
}

impl Drop for Secret32 {
    fn drop(&mut self) {
        zero(&mut self.0);
    }
}

impl core::fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret32(..)")
    }
}
