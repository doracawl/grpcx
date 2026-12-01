//! HMAC (RFC 2104) and HKDF (RFC 5869) over the crate's [`Hash`] family.

use crate::Hash;
use crate::hash::hash_impl;
use alloc::vec::Vec;

/// HMAC over a [`Hash`] — RFC 2104. Generic on the hash so each
/// monomorphization is zero-alloc.
pub struct Hmac<H: Hash> {
    ctx: ring::hmac::Context,
    _marker: core::marker::PhantomData<H>,
}

impl<H: Hash> Hmac<H> {
    /// Initialise an HMAC state from a key.
    pub fn new(key: &[u8]) -> Self {
        let alg = hash_impl::hmac_alg::<H>();
        let k = ring::hmac::Key::new(alg, key);
        Self {
            ctx: ring::hmac::Context::with_key(&k),
            _marker: core::marker::PhantomData,
        }
    }
    /// Absorb `bytes`.
    pub fn update(&mut self, bytes: &[u8]) {
        self.ctx.update(bytes);
    }
    /// Emit the MAC into `out` (length == `H::OUTPUT_LEN`).
    pub fn sign(self, out: &mut [u8]) {
        assert_eq!(out.len(), H::OUTPUT_LEN, "Hmac::sign: bad out len");
        let tag = self.ctx.sign();
        out.copy_from_slice(tag.as_ref());
    }
    /// Verify `tag` matches the MAC in constant time.
    pub fn verify(self, tag: &[u8]) -> Result<(), HmacError> {
        if tag.len() != H::OUTPUT_LEN {
            return Err(HmacError::BadLength);
        }
        let computed = self.ctx.sign();
        if ct_eq(computed.as_ref(), tag) {
            Ok(())
        } else {
            Err(HmacError::BadMac)
        }
    }
}

/// Constant-time slice comparison. Standard subtle-style — accumulates
/// the bitwise difference into a single byte so the loop never short-
/// circuits on a mismatched position.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Failure mode reported by [`Hmac::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmacError {
    /// MAC did not verify.
    BadMac,
    /// Tag length mismatch.
    BadLength,
}

/// HKDF (Extract-then-Expand) over a [`Hash`] — RFC 5869. Generic on
/// the hash so each monomorphization is zero-alloc on the hot path.
pub struct Hkdf<H: Hash> {
    prk: ring::hkdf::Prk,
    _marker: core::marker::PhantomData<H>,
}

impl<H: Hash> Hkdf<H> {
    /// HKDF-Extract: `PRK = HMAC(salt, ikm)`.
    pub fn extract(salt: &[u8], ikm: &[u8]) -> Self {
        let alg = hash_impl::hkdf_alg::<H>();
        let salt = ring::hkdf::Salt::new(alg, salt);
        Self {
            prk: salt.extract(ikm),
            _marker: core::marker::PhantomData,
        }
    }

    /// Wrap raw PRK bytes as an `Hkdf<H>` instance — for the TLS 1.3
    /// / QUIC pattern where the secret is itself an HKDF output (a
    /// traffic secret derived from the master secret) and must serve
    /// as the PRK input to a further [`Self::expand_label`] without
    /// being re-extracted. Equivalent to ring's
    /// `hkdf::Prk::new_less_safe` — "less safe" because the bytes
    /// have not been validated as an HKDF output by this call.
    pub fn from_prk(secret: &[u8]) -> Self {
        let alg = hash_impl::hkdf_alg::<H>();
        Self {
            prk: ring::hkdf::Prk::new_less_safe(alg, secret),
            _marker: core::marker::PhantomData,
        }
    }

    /// HKDF-Expand: `OKM = T(1) || T(2) || ...` up to `out.len()`.
    pub fn expand(&self, info: &[u8], out: &mut [u8]) -> Result<(), HkdfError> {
        let info_pieces: [&[u8]; 1] = [info];
        let okm = self
            .prk
            .expand(&info_pieces, OkmLen(out.len()))
            .map_err(|_| HkdfError::OutputTooLong)?;
        okm.fill(out).map_err(|_| HkdfError::OutputTooLong)
    }

    /// HKDF-Expand-Label (TLS 1.3 / QUIC) — RFC 8446 §7.1.
    ///
    /// The expansion info is the concatenation of:
    /// `u16 out.len() || u8 label.len() || "tls13 " || label || u8 context.len() || context`.
    pub fn expand_label(
        &self,
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), HkdfError> {
        const PREFIX: &[u8] = b"tls13 ";
        let total_label_len = PREFIX.len() + label.len();
        if out.len() > u16::MAX as usize
            || total_label_len > u8::MAX as usize
            || context.len() > u8::MAX as usize
        {
            return Err(HkdfError::OutputTooLong);
        }
        let mut info: Vec<u8> = Vec::with_capacity(2 + 1 + total_label_len + 1 + context.len());
        info.extend_from_slice(&(out.len() as u16).to_be_bytes());
        info.push(total_label_len as u8);
        info.extend_from_slice(PREFIX);
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        self.expand(&info, out)
    }
}

/// Failure mode reported by an [`Hkdf`] op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HkdfError {
    /// `out` longer than 255 * HashLen (RFC 5869 §2.3) or label /
    /// context out of range for `expand_label`.
    OutputTooLong,
    /// Internal failure.
    Internal,
}

/// Newtype to satisfy ring's `KeyType` for raw-byte-length OKM.
struct OkmLen(usize);
impl ring::hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}
