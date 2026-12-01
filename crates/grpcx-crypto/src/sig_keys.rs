//! Key generation and the extra signature encodings that a long-lived
//! identity key and a hardware-held device key need: an Ed25519 key
//! pair held in memory, and ECDSA P-256 with DER signatures (what
//! WebAuthn, the Secure Enclave and Android Keystore emit) beside the
//! fixed `r || s` form (what WebCrypto emits).

use crate::{EcdsaP256, Ed25519, SigError};
use alloc::vec::Vec;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, KeyPair};

/// An Ed25519 key pair held in memory.
///
/// The 32-byte seed is the whole private key; [`Self::seed`] hands it
/// out so the caller can keep it in a platform key store and rebuild
/// the pair with [`Self::from_seed`]. The seed copy held here is
/// zeroed on drop.
pub struct Ed25519KeyPair {
    seed: [u8; 32],
    pair: signature::Ed25519KeyPair,
}

impl Ed25519KeyPair {
    /// Generate a fresh key pair from the operating system's CSPRNG.
    ///
    /// # Errors
    /// [`SigError::Internal`] when the randomness source fails.
    pub fn generate() -> Result<Self, SigError> {
        let mut seed = [0u8; 32];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| SigError::Internal)?;
        let pair = Self::from_seed(&seed);
        crate::secret::zero(&mut seed);
        pair
    }

    /// Rebuild a key pair from its 32-byte seed (RFC 8032 §5.1.5).
    ///
    /// # Errors
    /// [`SigError::BadKey`] if ring refuses the seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, SigError> {
        let pair =
            signature::Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| SigError::BadKey)?;
        Ok(Self { seed: *seed, pair })
    }

    /// The 32-byte seed, for storing the key.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// The 32-byte public key.
    pub fn public_key(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.pair.public_key().as_ref());
        out
    }

    /// Sign `msg`, returning the 64-byte signature.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(self.pair.sign(msg).as_ref());
        out
    }
}

impl Drop for Ed25519KeyPair {
    fn drop(&mut self) {
        crate::secret::zero(&mut self.seed);
    }
}

impl Ed25519 {
    /// Verify a 64-byte signature with a 32-byte public key; the
    /// fixed-size form of [`crate::Sig::verify`].
    ///
    /// # Errors
    /// [`SigError::BadSignature`] when it does not verify.
    pub fn verify_fixed(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), SigError> {
        signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
            .verify(msg, sig)
            .map_err(|_| SigError::BadSignature)
    }
}

impl EcdsaP256 {
    /// Verify an ASN.1 DER `Ecdsa-Sig-Value` signature over `msg`
    /// (SHA-256 is applied to `msg`). `public_key` is the 65-byte
    /// uncompressed SEC1 point.
    ///
    /// # Errors
    /// [`SigError::BadKey`] for a public key of the wrong length,
    /// [`SigError::BadSignature`] when it does not verify or is not
    /// valid DER.
    pub fn verify_der(public_key: &[u8], msg: &[u8], sig_der: &[u8]) -> Result<(), SigError> {
        if public_key.len() != 65 {
            return Err(SigError::BadKey);
        }
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, public_key)
            .verify(msg, sig_der)
            .map_err(|_| SigError::BadSignature)
    }

    /// Verify a 64-byte fixed `r || s` signature over `msg`.
    ///
    /// # Errors
    /// As [`Self::verify_der`].
    pub fn verify_raw(public_key: &[u8], msg: &[u8], sig_raw: &[u8]) -> Result<(), SigError> {
        if public_key.len() != 65 {
            return Err(SigError::BadKey);
        }
        if sig_raw.len() != 64 {
            return Err(SigError::BadSignature);
        }
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, public_key)
            .verify(msg, sig_raw)
            .map_err(|_| SigError::BadSignature)
    }

    /// Generate a software P-256 private key as PKCS#8 v1 DER — for
    /// peers without a hardware key store and for tests.
    ///
    /// # Errors
    /// [`SigError::Internal`] when key generation fails.
    pub fn generate_pkcs8() -> Result<Vec<u8>, SigError> {
        let rng = SystemRandom::new();
        signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map(|doc| doc.as_ref().to_vec())
            .map_err(|_| SigError::Internal)
    }

    /// The 65-byte uncompressed public key of a PKCS#8 private key.
    ///
    /// # Errors
    /// [`SigError::BadKey`] for a malformed key.
    pub fn public_key_of(pkcs8: &[u8]) -> Result<[u8; 65], SigError> {
        let rng = SystemRandom::new();
        let kp = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8,
            &rng,
        )
        .map_err(|_| SigError::BadKey)?;
        let mut out = [0u8; 65];
        out.copy_from_slice(kp.public_key().as_ref());
        Ok(out)
    }

    /// Sign `msg` with a PKCS#8 private key, returning a DER signature.
    ///
    /// # Errors
    /// [`SigError::BadKey`] for a malformed key.
    pub fn sign_der(pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, SigError> {
        let rng = SystemRandom::new();
        let kp = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8,
            &rng,
        )
        .map_err(|_| SigError::BadKey)?;
        kp.sign(&rng, msg)
            .map(|s| s.as_ref().to_vec())
            .map_err(|_| SigError::Internal)
    }
}
