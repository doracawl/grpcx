//! The initiator's proof of its device key: an ECDSA P-256 signature
//! over the handshake challenge, or a WebAuthn assertion whose
//! challenge is the handshake challenge.

use super::wire::Reader;
use super::{E2eError, WebAuthnAssertion};
use crate::EcdsaP256;
use alloc::vec::Vec;

const FORM_RAW: u8 = 0;
const FORM_DER: u8 = 1;
const FORM_WEBAUTHN: u8 = 2;
const DER_MAX: usize = 72;
const AUTH_DATA_MAX: usize = 1024;
const CLIENT_DATA_MAX: usize = 2048;

/// A device's answer to a [`super::ProofRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceProof {
    /// ECDSA P-256 / SHA-256 over the 32-byte challenge, fixed
    /// `r || s` (WebCrypto's output).
    Raw([u8; 64]),
    /// ECDSA P-256 / SHA-256 over the 32-byte challenge, ASN.1 DER
    /// (Secure Enclave and Android Keystore output).
    Der(Vec<u8>),
    /// A WebAuthn `get()` assertion made with the challenge.
    WebAuthn(WebAuthnAssertion),
}

impl DeviceProof {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<(), E2eError> {
        match self {
            Self::Raw(sig) => {
                out.push(FORM_RAW);
                out.extend_from_slice(sig);
            }
            Self::Der(sig) => {
                if sig.is_empty() || sig.len() > DER_MAX {
                    return Err(E2eError::Malformed);
                }
                out.push(FORM_DER);
                out.push(sig.len() as u8);
                out.extend_from_slice(sig);
            }
            Self::WebAuthn(a) => {
                let ad = &a.authenticator_data;
                let cd = &a.client_data_json;
                if ad.len() > AUTH_DATA_MAX
                    || cd.len() > CLIENT_DATA_MAX
                    || a.signature.is_empty()
                    || a.signature.len() > DER_MAX
                {
                    return Err(E2eError::Malformed);
                }
                out.push(FORM_WEBAUTHN);
                out.extend_from_slice(&(ad.len() as u16).to_be_bytes());
                out.extend_from_slice(ad);
                out.extend_from_slice(&(cd.len() as u16).to_be_bytes());
                out.extend_from_slice(cd);
                out.push(a.signature.len() as u8);
                out.extend_from_slice(&a.signature);
            }
        }
        Ok(())
    }

    pub(crate) fn parse(r: &mut Reader<'_>) -> Result<Self, E2eError> {
        match r.u8()? {
            FORM_RAW => Ok(Self::Raw(r.array()?)),
            FORM_DER => {
                let n = r.u8()? as usize;
                if n == 0 || n > DER_MAX {
                    return Err(E2eError::Malformed);
                }
                Ok(Self::Der(r.take(n)?.to_vec()))
            }
            FORM_WEBAUTHN => {
                let n = r.u16()? as usize;
                if n > AUTH_DATA_MAX {
                    return Err(E2eError::Malformed);
                }
                let authenticator_data = r.take(n)?.to_vec();
                let n = r.u16()? as usize;
                if n > CLIENT_DATA_MAX {
                    return Err(E2eError::Malformed);
                }
                let client_data_json = r.take(n)?.to_vec();
                let n = r.u8()? as usize;
                if n == 0 || n > DER_MAX {
                    return Err(E2eError::Malformed);
                }
                let signature = r.take(n)?.to_vec();
                Ok(Self::WebAuthn(WebAuthnAssertion {
                    authenticator_data,
                    client_data_json,
                    signature,
                }))
            }
            _ => Err(E2eError::Malformed),
        }
    }

    /// Verify a signature-form proof over `challenge`.
    pub(crate) fn verify_signature(
        &self,
        public_key: &[u8; 65],
        challenge: &[u8; 32],
    ) -> Result<(), E2eError> {
        let r = match self {
            Self::Raw(sig) => EcdsaP256::verify_raw(public_key, challenge, sig),
            Self::Der(sig) => EcdsaP256::verify_der(public_key, challenge, sig),
            Self::WebAuthn(_) => return Err(E2eError::Mode),
        };
        r.map_err(|_| E2eError::BadSignature)
    }
}
