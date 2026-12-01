//! Incremental hashing (SHA-256 / 384 / 512) with a stack-resident output.

use crate::sealed;

/// A hash function (SHA-256, SHA-384, SHA-512).
///
/// `update` feeds bytes incrementally; `finalize` moves out the
/// fixed-length output. `OUTPUT_LEN` is an associated const so the
/// output is a stack array, not a `Vec`.
///
/// Sealed (`'static + Sized + private`) — external `impl` is not part
/// of the stable API.
pub trait Hash: Sized + 'static + sealed::Sealed {
    /// Length of the hash output, in bytes.
    const OUTPUT_LEN: usize;
    /// Block length used by HMAC, in bytes.
    const BLOCK_LEN: usize;
    /// Initialise a fresh state.
    fn new() -> Self;
    /// Absorb `bytes` into the state.
    fn update(&mut self, bytes: &[u8]);
    /// Consume the state and emit the hash output into `out`.
    /// `out.len()` must equal `OUTPUT_LEN`.
    fn finalize(self, out: &mut [u8]);
}

pub(crate) mod hash_impl {
    use super::Hash;
    use core::any::TypeId;
    use ring::{digest, hkdf, hmac};

    pub(crate) fn digest_alg<H: Hash>() -> &'static digest::Algorithm {
        let t = TypeId::of::<H>();
        if t == TypeId::of::<super::Sha256>() {
            &digest::SHA256
        } else if t == TypeId::of::<super::Sha384>() {
            &digest::SHA384
        } else if t == TypeId::of::<super::Sha512>() {
            &digest::SHA512
        } else {
            unreachable!("sealed Hash: only Sha256/Sha384/Sha512 are valid")
        }
    }

    pub(crate) fn hmac_alg<H: Hash>() -> hmac::Algorithm {
        let t = TypeId::of::<H>();
        if t == TypeId::of::<super::Sha256>() {
            hmac::HMAC_SHA256
        } else if t == TypeId::of::<super::Sha384>() {
            hmac::HMAC_SHA384
        } else if t == TypeId::of::<super::Sha512>() {
            hmac::HMAC_SHA512
        } else {
            unreachable!("sealed Hash: only Sha256/Sha384/Sha512 are valid")
        }
    }

    pub(crate) fn hkdf_alg<H: Hash>() -> hkdf::Algorithm {
        let t = TypeId::of::<H>();
        if t == TypeId::of::<super::Sha256>() {
            hkdf::HKDF_SHA256
        } else if t == TypeId::of::<super::Sha384>() {
            hkdf::HKDF_SHA384
        } else if t == TypeId::of::<super::Sha512>() {
            hkdf::HKDF_SHA512
        } else {
            unreachable!("sealed Hash: only Sha256/Sha384/Sha512 are valid")
        }
    }

    /// Per-hash state — one `digest::Context`. Each public hash type
    /// is a newtype over this, so the trait impls are one-liners.
    pub(super) struct Incremental {
        ctx: digest::Context,
    }

    impl Incremental {
        pub(super) fn new<H: Hash>() -> Self {
            Self {
                ctx: digest::Context::new(digest_alg::<H>()),
            }
        }
        pub(super) fn update(&mut self, bytes: &[u8]) {
            self.ctx.update(bytes);
        }
        pub(super) fn finalize<H: Hash>(self, out: &mut [u8]) {
            assert_eq!(out.len(), H::OUTPUT_LEN, "Hash::finalize: bad out len");
            let d = self.ctx.finish();
            out.copy_from_slice(d.as_ref());
        }
    }
}

/// SHA-256 — FIPS 180-4, 32-byte output, 64-byte block.
pub struct Sha256(hash_impl::Incremental);
impl Hash for Sha256 {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 64;
    fn new() -> Self {
        Self(hash_impl::Incremental::new::<Self>())
    }
    fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    fn finalize(self, out: &mut [u8]) {
        self.0.finalize::<Self>(out);
    }
}

/// SHA-384 — FIPS 180-4, 48-byte output, 128-byte block.
pub struct Sha384(hash_impl::Incremental);
impl Hash for Sha384 {
    const OUTPUT_LEN: usize = 48;
    const BLOCK_LEN: usize = 128;
    fn new() -> Self {
        Self(hash_impl::Incremental::new::<Self>())
    }
    fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    fn finalize(self, out: &mut [u8]) {
        self.0.finalize::<Self>(out);
    }
}

/// SHA-512 — FIPS 180-4, 64-byte output, 128-byte block.
pub struct Sha512(hash_impl::Incremental);
impl Hash for Sha512 {
    const OUTPUT_LEN: usize = 64;
    const BLOCK_LEN: usize = 128;
    fn new() -> Self {
        Self(hash_impl::Incremental::new::<Self>())
    }
    fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    fn finalize(self, out: &mut [u8]) {
        self.0.finalize::<Self>(out);
    }
}
