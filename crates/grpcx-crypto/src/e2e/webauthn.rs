//! WebAuthn assertion verification (WebAuthn Level 3 §7.2) for ES256
//! credentials: the checks a relying party makes on the output of
//! `navigator.credentials.get()`.

use super::json::{Value, object_members};
use crate::{EcdsaP256, Hash, Sha256};
use alloc::string::String;
use alloc::vec::Vec;
use base64_rfc4648::{Alphabet, encode_with};

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;
const AUTH_DATA_MIN: usize = 37;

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
    /// credential data (not allowed in an assertion), or with a length
    /// that does not match its ED (extensions) flag.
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
    check_client_data(rp, challenge, &assertion.client_data_json)?;
    let ad = &assertion.authenticator_data;
    if ad.len() < AUTH_DATA_MIN {
        return Err(WebAuthnError::AuthenticatorData);
    }
    if ad[..32] != sha256(rp.rp_id.as_bytes()) {
        return Err(WebAuthnError::RpIdHash);
    }
    let flags = ad[32];
    // without AT, only extensions may follow the 37 fixed bytes
    let has_extensions = ad.len() > AUTH_DATA_MIN;
    if flags & FLAG_AT != 0 || (flags & FLAG_ED != 0) != has_extensions {
        return Err(WebAuthnError::AuthenticatorData);
    }
    if flags & FLAG_UP == 0 {
        return Err(WebAuthnError::UserPresent);
    }
    if require_user_verified && flags & FLAG_UV == 0 {
        return Err(WebAuthnError::UserVerified);
    }
    let count = u32::from_be_bytes([ad[33], ad[34], ad[35], ad[36]]);
    if (count != 0 || stored_sign_count != 0) && count <= stored_sign_count {
        return Err(WebAuthnError::SignCount);
    }
    let mut signed = Vec::with_capacity(ad.len() + 32);
    signed.extend_from_slice(ad);
    signed.extend_from_slice(&sha256(&assertion.client_data_json));
    EcdsaP256::verify_der(public_key, &signed, &assertion.signature)
        .map_err(|_| WebAuthnError::Signature)?;
    Ok(count)
}

fn check_client_data(
    rp: &RelyingParty,
    challenge: &[u8],
    json: &[u8],
) -> Result<(), WebAuthnError> {
    let members = object_members(json).ok_or(WebAuthnError::ClientData)?;
    let get = |name: &str| members.iter().find(|(k, _)| k == name).map(|(_, v)| v);
    let text = |name: &str| match get(name) {
        Some(Value::Str(s)) => Ok(s.as_str()),
        _ => Err(WebAuthnError::ClientData),
    };
    if text("type")? != "webauthn.get" {
        return Err(WebAuthnError::Type);
    }
    let mut want = encode_with(challenge, Alphabet::UrlSafe);
    while want.ends_with('=') {
        want.pop();
    }
    if text("challenge")? != want {
        return Err(WebAuthnError::Challenge);
    }
    let origin = text("origin")?;
    if !rp.origins.iter().any(|o| o == origin) {
        return Err(WebAuthnError::Origin);
    }
    match get("crossOrigin") {
        None | Some(Value::Bool(false)) => {}
        _ => return Err(WebAuthnError::Origin),
    }
    if get("topOrigin").is_some() {
        return Err(WebAuthnError::Origin);
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}
