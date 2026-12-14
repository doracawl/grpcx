//! COSE_Key credential public keys (RFC 9052 §7, RFC 9053) and the
//! signature checks for them.

use crate::Error;
use crate::cbor::{self, Value};
use alloc::vec::Vec;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};

const KTY: i64 = 1;
const ALG: i64 = 3;
const CRV_OR_N: i64 = -1;
const X_OR_E: i64 = -2;
const Y: i64 = -3;
const D: i64 = -4;

const KTY_OKP: i64 = 1;
const KTY_EC2: i64 = 2;
const KTY_RSA: i64 = 3;
const CRV_P256: i64 = 1;
const CRV_P384: i64 = 2;
const CRV_ED25519: i64 = 6;

/// A COSE algorithm this crate verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoseAlgorithm {
    /// ECDSA with SHA-256 on P-256 (-7).
    Es256,
    /// ECDSA with SHA-384 on P-384 (-35).
    Es384,
    /// EdDSA (-8), here only on Ed25519.
    EdDsa,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (-257).
    Rs256,
}

impl CoseAlgorithm {
    /// The COSE algorithm identifier.
    pub const fn id(self) -> i64 {
        match self {
            CoseAlgorithm::Es256 => -7,
            CoseAlgorithm::Es384 => -35,
            CoseAlgorithm::EdDsa => -8,
            CoseAlgorithm::Rs256 => -257,
        }
    }

    /// The algorithm with identifier `id`, if implemented.
    pub const fn from_id(id: i64) -> Option<Self> {
        match id {
            -7 => Some(CoseAlgorithm::Es256),
            -35 => Some(CoseAlgorithm::Es384),
            -8 => Some(CoseAlgorithm::EdDsa),
            -257 => Some(CoseAlgorithm::Rs256),
            _ => None,
        }
    }
}

/// A credential public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialPublicKey {
    /// P-256 point, `alg` -7.
    Es256 {
        /// Affine x, big-endian.
        x: [u8; 32],
        /// Affine y, big-endian.
        y: [u8; 32],
    },
    /// P-384 point, `alg` -35.
    Es384 {
        /// Affine x, big-endian.
        x: [u8; 48],
        /// Affine y, big-endian.
        y: [u8; 48],
    },
    /// Ed25519 key, `alg` -8.
    Ed25519 {
        /// The 32-byte public key.
        x: [u8; 32],
    },
    /// RSA key of 2048 to 8192 bits, `alg` -257. EC2 points and Ed25519
    /// keys are not checked against their curve when parsed; an invalid
    /// one fails every signature check.
    Rs256 {
        /// Modulus, big-endian without leading zeros.
        n: Vec<u8>,
        /// Public exponent, big-endian without leading zeros.
        e: Vec<u8>,
    },
}

impl CredentialPublicKey {
    /// Parse a COSE_Key that is exactly `bytes`.
    ///
    /// # Errors
    /// [`Error::Cbor`] for malformed CBOR, [`Error::CoseKey`],
    /// [`Error::CoseKeyMismatch`] or [`Error::UnsupportedAlgorithm`].
    pub fn from_cose(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_cbor(&cbor::decode(bytes)?)
    }

    /// Parse a decoded COSE_Key. `kty` and `alg` are required (WebAuthn
    /// §6.5.1.1); parameters with other labels are ignored, except that
    /// a private key (`d`) is refused.
    ///
    /// # Errors
    /// As [`CredentialPublicKey::from_cose`].
    pub fn from_cbor(v: &Value<'_>) -> Result<Self, Error> {
        let map = v.as_map().ok_or(Error::CoseKey)?;
        if map
            .iter()
            .any(|(k, _)| k.as_i64().is_none() && k.as_text().is_none())
        {
            return Err(Error::CoseKey);
        }
        let int = |label| v.get_int(label).map(|x| x.as_i64().ok_or(Error::CoseKey));
        let bytes = |label| v.get_int(label).map(|x| x.as_bytes().ok_or(Error::CoseKey));
        let kty = int(KTY).ok_or(Error::CoseKey)??;
        let alg = int(ALG).ok_or(Error::CoseKey)??;
        let (x_label, y_label) = (X_OR_E, Y);
        match kty {
            KTY_EC2 => {
                if v.get_int(D).is_some() {
                    return Err(Error::CoseKey);
                }
                let crv = int(CRV_OR_N).ok_or(Error::CoseKey)??;
                let x = bytes(x_label).ok_or(Error::CoseKey)??;
                // a boolean y is point compression, which WebAuthn excludes
                let y = bytes(y_label).ok_or(Error::CoseKey)??;
                match (alg, crv) {
                    (-7, CRV_P256) => Ok(CredentialPublicKey::Es256 {
                        x: x.try_into().map_err(|_| Error::CoseKey)?,
                        y: y.try_into().map_err(|_| Error::CoseKey)?,
                    }),
                    (-35, CRV_P384) => Ok(CredentialPublicKey::Es384 {
                        x: x.try_into().map_err(|_| Error::CoseKey)?,
                        y: y.try_into().map_err(|_| Error::CoseKey)?,
                    }),
                    (-7 | -35 | -36, _) if !matches!((alg, crv), (-36, 3)) => {
                        Err(Error::CoseKeyMismatch)
                    }
                    (-36, _) => Err(Error::UnsupportedAlgorithm(alg)),
                    _ => Err(not_for_kty(alg)),
                }
            }
            KTY_OKP => {
                if v.get_int(D).is_some() {
                    return Err(Error::CoseKey);
                }
                let crv = int(CRV_OR_N).ok_or(Error::CoseKey)??;
                let x = bytes(x_label).ok_or(Error::CoseKey)??;
                match (alg, crv) {
                    (-8, CRV_ED25519) => Ok(CredentialPublicKey::Ed25519 {
                        x: x.try_into().map_err(|_| Error::CoseKey)?,
                    }),
                    // Ed448
                    (-8, 7) => Err(Error::UnsupportedAlgorithm(alg)),
                    (-8, _) => Err(Error::CoseKeyMismatch),
                    _ => Err(not_for_kty(alg)),
                }
            }
            KTY_RSA => {
                if map
                    .iter()
                    .any(|(k, _)| matches!(k.as_i64(), Some(-12..=-3)))
                {
                    return Err(Error::CoseKey);
                }
                let n = bytes(CRV_OR_N).ok_or(Error::CoseKey)??;
                let e = bytes(X_OR_E).ok_or(Error::CoseKey)??;
                // 2048 to 8192 bits, the range ring verifies; e at most 33
                // bits
                if n.first().is_none_or(|&b| b == 0)
                    || !(256..=1024).contains(&n.len())
                    || e.first().is_none_or(|&b| b == 0)
                    || e.len() > 5
                {
                    return Err(Error::CoseKey);
                }
                match alg {
                    -257 => Ok(CredentialPublicKey::Rs256 {
                        n: n.to_vec(),
                        e: e.to_vec(),
                    }),
                    // PS256..PS512, RS384, RS512, RS1
                    -37 | -38 | -39 | -258 | -259 | -65535 => Err(Error::UnsupportedAlgorithm(alg)),
                    _ => Err(not_for_kty(alg)),
                }
            }
            _ => Err(Error::CoseKey),
        }
    }

    /// The key's algorithm.
    pub fn algorithm(&self) -> CoseAlgorithm {
        match self {
            CredentialPublicKey::Es256 { .. } => CoseAlgorithm::Es256,
            CredentialPublicKey::Es384 { .. } => CoseAlgorithm::Es384,
            CredentialPublicKey::Ed25519 { .. } => CoseAlgorithm::EdDsa,
            CredentialPublicKey::Rs256 { .. } => CoseAlgorithm::Rs256,
        }
    }

    /// An ES256 key from a 65-byte uncompressed SEC1 point.
    ///
    /// # Errors
    /// [`Error::CoseKey`] if `sec1` is not 65 bytes starting with 0x04.
    pub fn from_sec1_p256(sec1: &[u8]) -> Result<Self, Error> {
        match sec1 {
            [4, rest @ ..] if rest.len() == 64 => Ok(CredentialPublicKey::Es256 {
                x: rest[..32].try_into().map_err(|_| Error::CoseKey)?,
                y: rest[32..].try_into().map_err(|_| Error::CoseKey)?,
            }),
            _ => Err(Error::CoseKey),
        }
    }

    /// Encode as a COSE_Key, for storage.
    pub fn to_cose(&self) -> Vec<u8> {
        let i = |n: i64| {
            if n < 0 {
                Value::Negative((-1 - n) as u64)
            } else {
                Value::Unsigned(n as u64)
            }
        };
        let alg = i(self.algorithm().id());
        let map = match self {
            CredentialPublicKey::Es256 { x, y } => alloc::vec![
                (i(KTY), i(KTY_EC2)),
                (i(ALG), alg),
                (i(CRV_OR_N), i(CRV_P256)),
                (i(X_OR_E), Value::Bytes(x)),
                (i(Y), Value::Bytes(y)),
            ],
            CredentialPublicKey::Es384 { x, y } => alloc::vec![
                (i(KTY), i(KTY_EC2)),
                (i(ALG), alg),
                (i(CRV_OR_N), i(CRV_P384)),
                (i(X_OR_E), Value::Bytes(x)),
                (i(Y), Value::Bytes(y)),
            ],
            CredentialPublicKey::Ed25519 { x } => alloc::vec![
                (i(KTY), i(KTY_OKP)),
                (i(ALG), alg),
                (i(CRV_OR_N), i(CRV_ED25519)),
                (i(X_OR_E), Value::Bytes(x)),
            ],
            CredentialPublicKey::Rs256 { n, e } => alloc::vec![
                (i(KTY), i(KTY_RSA)),
                (i(ALG), alg),
                (i(CRV_OR_N), Value::Bytes(n)),
                (i(X_OR_E), Value::Bytes(e)),
            ],
        };
        cbor::encode(&Value::Map(map))
    }

    /// Verify `sig` over `msg`: ASN.1 DER ECDSA for ES256 / ES384, a
    /// 64-byte signature for Ed25519, PKCS#1 v1.5 for RS256.
    ///
    /// # Errors
    /// [`Error::Signature`] when it does not verify, including when the
    /// key itself is invalid (a point off the curve, an RSA modulus
    /// outside 2048..=8192 bits).
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let ok = match self {
            CredentialPublicKey::Es256 { x, y } => {
                let mut point = [4u8; 65];
                point[1..33].copy_from_slice(x);
                point[33..].copy_from_slice(y);
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &point).verify(msg, sig)
            }
            CredentialPublicKey::Es384 { x, y } => {
                let mut point = [4u8; 97];
                point[1..49].copy_from_slice(x);
                point[49..].copy_from_slice(y);
                UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_ASN1, &point).verify(msg, sig)
            }
            CredentialPublicKey::Ed25519 { x } => {
                UnparsedPublicKey::new(&signature::ED25519, x).verify(msg, sig)
            }
            CredentialPublicKey::Rs256 { n, e } => RsaPublicKeyComponents { n, e }.verify(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                msg,
                sig,
            ),
        };
        ok.map_err(|_| Error::Signature)
    }
}

// `alg` does not belong to the key type it came with: a known
// signature algorithm of another key type is a mismatch, anything else
// is not implemented
fn not_for_kty(alg: i64) -> Error {
    match alg {
        -7 | -35 | -36 | -8 | -257 | -258 | -259 | -37 | -38 | -39 | -65535 => {
            Error::CoseKeyMismatch
        }
        _ => Error::UnsupportedAlgorithm(alg),
    }
}
