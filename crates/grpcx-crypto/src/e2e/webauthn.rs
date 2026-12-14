//! WebAuthn assertion verification (WebAuthn Level 3 §7.2) for ES256
//! credentials: the checks a relying party makes on the output of
//! `navigator.credentials.get()`, done by `webauthn-l3`.

use alloc::string::String;
use alloc::vec::Vec;
use webauthn_l3::assertion::{
    AssertionExpectation, CredentialRecord, SignCount, verify_signed_data,
};
use webauthn_l3::{CredentialPublicKey, Error};

/// The output of a WebAuthn `get()` call, as the client hands it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnAssertion {
    /// `response.authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// `response.clientDataJSON`, the exact bytes.
    pub client_data_json: Vec<u8>,
    /// `response.signature`: ASN.1 DER ECDSA over
    /// `authenticatorData || SHA-256(clientDataJSON)`.
    pub signature: Vec<u8>,
}

/// The relying party an assertion must be for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    /// The RP ID; `rpIdHash` must be its SHA-256.
    pub rp_id: String,
    /// Origins accepted in `clientDataJSON.origin`, exact match.
    pub origins: Vec<String>,
}

/// Which check an assertion failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebAuthnError {
    /// `authenticatorData` shorter than 37 bytes, carrying attested
    /// credential data (not allowed in an assertion), with a length
    /// that does not match its ED (extensions) flag, extensions that are
    /// not one CBOR map, or BS set without BE.
    AuthenticatorData,
    /// `rpIdHash` is not SHA-256 of the RP ID.
    RpIdHash,
    /// The user-present flag is clear.
    UserPresent,
    /// The user-verified flag is clear and verification was required.
    UserVerified,
    /// The signature counter did not move forward.
    SignCount,
    /// `clientDataJSON` is not a JSON object with string `type`,
    /// `challenge` and `origin`.
    ClientData,
    /// `type` is not `webauthn.get`.
    Type,
    /// `challenge` is not the expected one.
    Challenge,
    /// `origin` is not accepted, or the call was cross-origin.
    Origin,
    /// The signature does not verify with the credential key.
    Signature,
}

/// Verify `assertion` against `rp`, the credential's 65-byte P-256
/// public key and the `challenge` the relying party issued.
///
/// `stored_sign_count` is the counter recorded for this credential;
/// when either it or the new counter is non-zero, the new one must be
/// greater. On success returns the new counter for the caller to
/// store.
///
/// # Errors
/// The first [`WebAuthnError`] check that failed.
pub fn verify_assertion(
    rp: &RelyingParty,
    public_key: &[u8],
    challenge: &[u8],
    assertion: &WebAuthnAssertion,
    stored_sign_count: u32,
    require_user_verified: bool,
) -> Result<u32, WebAuthnError> {
    let key =
        CredentialPublicKey::from_sec1_p256(public_key).map_err(|_| WebAuthnError::Signature)?;
    let exp = AssertionExpectation {
        rp_id: &rp.rp_id,
        origins: &rp.origins,
        top_origins: &[],
        challenge,
        user_verification_required: require_user_verified,
    };
    let record = CredentialRecord {
        id: &[],
        public_key: &key,
        sign_count: stored_sign_count,
        backup_eligible: None,
    };
    let outcome = verify_signed_data(
        &exp,
        &record,
        &assertion.client_data_json,
        &assertion.authenticator_data,
        &assertion.signature,
    )
    .map_err(map_error)?;
    if outcome.sign_count_status == SignCount::NotIncreased {
        return Err(WebAuthnError::SignCount);
    }
    Ok(outcome.sign_count)
}

// the key is already parsed, so COSE errors can only come from the
// authenticator data
fn map_error(e: Error) -> WebAuthnError {
    match e {
        Error::ClientDataJson => WebAuthnError::ClientData,
        Error::ClientDataType => WebAuthnError::Type,
        Error::Challenge | Error::ChallengeTooShort => WebAuthnError::Challenge,
        Error::Origin | Error::TopOrigin => WebAuthnError::Origin,
        Error::RpIdHash => WebAuthnError::RpIdHash,
        Error::UserPresent => WebAuthnError::UserPresent,
        Error::UserVerified => WebAuthnError::UserVerified,
        Error::Signature => WebAuthnError::Signature,
        _ => WebAuthnError::AuthenticatorData,
    }
}
