//! Registering a new credential (WebAuthn §7.1).

use crate::attestation::{AttestationObject, AttestationType};
use crate::auth_data::AuthenticatorData;
use crate::client_data::CollectedClientData;
use crate::cose::{CoseAlgorithm, CredentialPublicKey};
use crate::{Error, MIN_CHALLENGE_LEN, sha256};
use alloc::string::String;
use alloc::vec::Vec;

/// What the relying party expects of a registration; all of it comes
/// from the options it sent and the state it kept.
#[derive(Debug, Clone, Copy)]
pub struct RegistrationExpectation<'a> {
    /// The RP ID the credential must be scoped to.
    pub rp_id: &'a str,
    /// Accepted `clientDataJSON.origin` values, exact match.
    pub origins: &'a [String],
    /// Accepted `topOrigin` values for calls from a cross-origin
    /// iframe; empty refuses such calls.
    pub top_origins: &'a [String],
    /// The challenge sent in the creation options, 16 bytes or more.
    pub challenge: &'a [u8],
    /// Whether UV must be set (`userVerification: "required"`).
    pub user_verification_required: bool,
    /// Whether UP must be set; false only for conditional creation.
    pub user_presence_required: bool,
    /// The algorithms offered in `pubKeyCredParams`.
    pub algorithms: &'a [CoseAlgorithm],
}

/// What the client returned from `navigator.credentials.create()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationResponse {
    /// `rawId`.
    pub raw_id: Vec<u8>,
    /// `response.clientDataJSON`, the exact bytes.
    pub client_data_json: Vec<u8>,
    /// `response.attestationObject`.
    pub attestation_object: Vec<u8>,
    /// `response.getTransports()`, passed through for storage.
    pub transports: Vec<String>,
}

/// A credential that passed every registration check: what the
/// relying party stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredCredential {
    /// The credential ID.
    pub id: Vec<u8>,
    /// The credential public key.
    pub public_key: CredentialPublicKey,
    /// The COSE_Key bytes exactly as the authenticator sent them.
    pub public_key_cose: Vec<u8>,
    /// The initial signature counter.
    pub sign_count: u32,
    /// The authenticator's AAGUID (all zero when the client removed it).
    pub aaguid: [u8; 16],
    /// UV was set.
    pub user_verified: bool,
    /// BE was set; fixed for the credential's lifetime.
    pub backup_eligible: bool,
    /// BS was set.
    pub backup_state: bool,
    /// The kind of attestation verified.
    pub attestation: AttestationType,
    /// Authenticator extension outputs (a CBOR map), if any.
    pub extensions: Option<Vec<u8>>,
    /// The transports the client reported.
    pub transports: Vec<String>,
}

/// Run the registration checks of §7.1 in the specification's order.
/// Left to the caller: processing extension outputs, deciding whether
/// the attestation type is acceptable, and refusing a credential ID
/// already registered to any user.
///
/// # Errors
/// The first [`Error`] check that failed.
pub fn verify_registration(
    exp: &RegistrationExpectation<'_>,
    resp: &RegistrationResponse,
) -> Result<RegisteredCredential, Error> {
    if exp.challenge.len() < MIN_CHALLENGE_LEN {
        return Err(Error::ChallengeTooShort);
    }
    // client data
    CollectedClientData::parse(&resp.client_data_json)?.check(
        "webauthn.create",
        exp.challenge,
        exp.origins,
        exp.top_origins,
    )?;
    let client_data_hash = sha256(&resp.client_data_json);
    // attestation object and authenticator data
    let att = AttestationObject::parse(&resp.attestation_object)?;
    let ad = AuthenticatorData::parse(att.auth_data)?;
    let acd = ad
        .attested_credential_data
        .as_ref()
        .ok_or(Error::MissingAttestedCredentialData)?;
    // rpIdHash
    if ad.rp_id_hash != sha256(exp.rp_id.as_bytes()) {
        return Err(Error::RpIdHash);
    }
    // UP, UV, BS without BE
    if exp.user_presence_required && !ad.flags.user_present() {
        return Err(Error::UserPresent);
    }
    if exp.user_verification_required && !ad.flags.user_verified() {
        return Err(Error::UserVerified);
    }
    if !ad.flags.backup_eligible() && ad.flags.backup_state() {
        return Err(Error::BackupState);
    }
    // alg must be one of pubKeyCredParams
    let alg = acd.public_key.algorithm();
    if !exp.algorithms.contains(&alg) {
        return Err(Error::AlgorithmNotAllowed(alg.id()));
    }
    // attestation statement
    let attestation = att.verify(&acd.public_key, &client_data_hash)?;
    // the 1023-byte limit is enforced while parsing; the ID the client reports
    // must be the one the authenticator attested
    if resp.raw_id != acd.credential_id {
        return Err(Error::CredentialIdMismatch);
    }
    Ok(RegisteredCredential {
        id: acd.credential_id.to_vec(),
        public_key: acd.public_key.clone(),
        public_key_cose: acd.public_key_cose.to_vec(),
        sign_count: ad.sign_count,
        aaguid: acd.aaguid,
        user_verified: ad.flags.user_verified(),
        backup_eligible: ad.flags.backup_eligible(),
        backup_state: ad.flags.backup_state(),
        attestation,
        extensions: ad.extensions.map(<[u8]>::to_vec),
        transports: resp.transports.clone(),
    })
}
