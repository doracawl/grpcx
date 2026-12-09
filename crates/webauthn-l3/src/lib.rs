#![doc = include_str!("../README.md")]
#![no_std]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

extern crate alloc;

pub mod assertion;
pub mod attestation;
pub mod auth_data;
pub mod b64url;
pub mod cbor;
pub mod ceremony;
pub mod client_data;
pub mod cose;
mod error;
mod json;
pub mod options;
mod passkey;
pub mod registration;
mod response;
pub mod store;

#[cfg(feature = "soft-authenticator")]
pub mod soft;
#[cfg(feature = "soft-authenticator")]
pub mod vectors;

pub use assertion::{
    AssertionExpectation, AssertionOutcome, AssertionResponse, CredentialRecord, SignCount,
    verify_assertion,
};
pub use attestation::AttestationType;
pub use ceremony::{
    AuthenticationResult, Passkey, PendingAuthentication, PendingRegistration, RelyingParty,
    credential_id,
};
pub use cose::{CoseAlgorithm, CredentialPublicKey};
pub use error::Error;
pub use options::{ResidentKey, UserVerification, new_challenge, new_user_handle};
pub use registration::{
    RegisteredCredential, RegistrationExpectation, RegistrationResponse, verify_registration,
};

/// Shortest challenge accepted (WebAuthn §13.4.3).
pub const MIN_CHALLENGE_LEN: usize = 16;

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[doc(hidden)]
pub mod __fuzz {
    /// Run every parser over `data`; none may panic.
    pub fn parse_all(data: &[u8]) {
        let _ = crate::cbor::decode(data);
        if let Ok(v) = crate::cbor::decode(data) {
            let again = crate::cbor::encode(&v);
            assert_eq!(crate::cbor::decode(&again).as_ref(), Ok(&v));
        }
        let _ = crate::json::parse_object(data);
        let _ = crate::client_data::CollectedClientData::parse(data);
        let _ = crate::auth_data::AuthenticatorData::parse(data);
        let _ = crate::attestation::AttestationObject::parse(data);
        let _ = crate::cose::CredentialPublicKey::from_cose(data);
        let _ = crate::RegistrationResponse::from_json(data);
        let _ = crate::AssertionResponse::from_json(data);
        let _ = crate::Passkey::from_json(data);
        let _ = crate::PendingRegistration::from_json(data);
        let _ = crate::PendingAuthentication::from_json(data);
    }
}
