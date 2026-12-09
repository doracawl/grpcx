//! Verifying an authentication assertion (WebAuthn §7.2).

use crate::auth_data::AuthenticatorData;
use crate::client_data::CollectedClientData;
use crate::cose::CredentialPublicKey;
use crate::{Error, MIN_CHALLENGE_LEN, sha256};
use alloc::string::String;
use alloc::vec::Vec;

/// What the relying party expects of an assertion.
#[derive(Debug, Clone, Copy)]
pub struct AssertionExpectation<'a> {
    /// The RP ID the credential is scoped to.
    pub rp_id: &'a str,
    /// Accepted `clientDataJSON.origin` values, exact match.
    pub origins: &'a [String],
    /// Accepted `topOrigin` values; empty refuses cross-origin calls.
    pub top_origins: &'a [String],
    /// The challenge sent in the request options, 16 bytes or more.
    pub challenge: &'a [u8],
    /// Whether UV must be set (`userVerification: "required"`).
    pub user_verification_required: bool,
}

/// The stored state of the credential the assertion names.
#[derive(Debug, Clone, Copy)]
pub struct CredentialRecord<'a> {
    /// The credential ID.
    pub id: &'a [u8],
    /// The credential public key.
    pub public_key: &'a CredentialPublicKey,
    /// The stored signature counter.
    pub sign_count: u32,
    /// BE as recorded at registration; `None` skips the check that BE
    /// has not changed, for records that never stored it.
    pub backup_eligible: Option<bool>,
}

/// What the client returned from `navigator.credentials.get()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionResponse {
    /// `rawId`.
    pub raw_id: Vec<u8>,
    /// `response.clientDataJSON`, the exact bytes.
    pub client_data_json: Vec<u8>,
    /// `response.authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// `response.signature`.
    pub signature: Vec<u8>,
    /// `response.userHandle`, if the authenticator returned one.
    pub user_handle: Option<Vec<u8>>,
}

/// How the signature counter moved (§6.1.1, §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignCount {
    /// Both the stored and the new counter are 0: the authenticator
    /// does not keep a counter.
    Unused,
    /// The new counter is greater than the stored one.
    Increased,
    /// The new counter is not greater than the stored one although one
    /// of them is non-zero. The specification calls this a signal that
    /// the authenticator may have been cloned and leaves the decision
    /// to the relying party; the assertion is otherwise valid.
    NotIncreased,
}

/// A verified assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionOutcome {
    /// The counter the authenticator reported.
    pub sign_count: u32,
    /// How it compares with the stored one.
    pub sign_count_status: SignCount,
    /// UV was set.
    pub user_verified: bool,
    /// BE was set.
    pub backup_eligible: bool,
    /// BS was set; the relying party may update its record.
    pub backup_state: bool,
    /// Authenticator extension outputs (a CBOR map), if any.
    pub extensions: Option<Vec<u8>>,
}

/// Verify the signed parts of an assertion for the credential `record`:
/// the §7.2 checks from parsing `clientDataJSON` to the signature
/// counter. Which credential and user the assertion is for is checked
/// by [`check_identity`].
///
/// A counter that did not increase is reported in
/// [`AssertionOutcome::sign_count_status`], not as an error.
///
/// # Errors
/// The first [`Error`] check that failed.
pub fn verify_signed_data(
    exp: &AssertionExpectation<'_>,
    record: &CredentialRecord<'_>,
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
) -> Result<AssertionOutcome, Error> {
    if exp.challenge.len() < MIN_CHALLENGE_LEN {
        return Err(Error::ChallengeTooShort);
    }
    // client data
    CollectedClientData::parse(client_data_json)?.check(
        "webauthn.get",
        exp.challenge,
        exp.origins,
        exp.top_origins,
    )?;
    let ad = AuthenticatorData::parse(authenticator_data)?;
    if ad.attested_credential_data.is_some() {
        return Err(Error::UnexpectedAttestedCredentialData);
    }
    // rpIdHash
    if ad.rp_id_hash != sha256(exp.rp_id.as_bytes()) {
        return Err(Error::RpIdHash);
    }
    // UP, UV, BS without BE
    if !ad.flags.user_present() {
        return Err(Error::UserPresent);
    }
    if exp.user_verification_required && !ad.flags.user_verified() {
        return Err(Error::UserVerified);
    }
    if !ad.flags.backup_eligible() && ad.flags.backup_state() {
        return Err(Error::BackupState);
    }
    // BE must not change
    if record
        .backup_eligible
        .is_some_and(|be| be != ad.flags.backup_eligible())
    {
        return Err(Error::BackupEligibility);
    }
    // signature over authenticatorData || SHA-256(clientDataJSON)
    let mut signed = Vec::with_capacity(authenticator_data.len() + 32);
    signed.extend_from_slice(authenticator_data);
    signed.extend_from_slice(&sha256(client_data_json));
    record.public_key.verify(&signed, signature)?;
    // signature counter (§6.1.1)
    let status = if ad.sign_count == 0 && record.sign_count == 0 {
        SignCount::Unused
    } else if ad.sign_count > record.sign_count {
        SignCount::Increased
    } else {
        SignCount::NotIncreased
    };
    Ok(AssertionOutcome {
        sign_count: ad.sign_count,
        sign_count_status: status,
        user_verified: ad.flags.user_verified(),
        backup_eligible: ad.flags.backup_eligible(),
        backup_state: ad.flags.backup_state(),
        extensions: ad.extensions.map(<[u8]>::to_vec),
    })
}

/// The first checks of §7.2: the assertion names the stored credential, the
/// credential was allowed, and the user handle (when returned) is the
/// credential owner's.
///
/// `allow_credentials` is the list sent in the request options; when it
/// was empty (a discoverable-credential request) the response must
/// carry a user handle. `owner` is the user handle stored with the
/// credential, when known.
///
/// # Errors
/// [`Error::CredentialIdMismatch`], [`Error::CredentialNotAllowed`] or
/// [`Error::UserHandle`].
pub fn check_identity(
    resp: &AssertionResponse,
    record_id: &[u8],
    allow_credentials: &[Vec<u8>],
    owner: Option<&[u8]>,
) -> Result<(), Error> {
    if resp.raw_id != record_id {
        return Err(Error::CredentialIdMismatch);
    }
    if !allow_credentials.is_empty() && !allow_credentials.contains(&resp.raw_id) {
        return Err(Error::CredentialNotAllowed);
    }
    match (&resp.user_handle, owner) {
        (None, _) if allow_credentials.is_empty() => Err(Error::UserHandle),
        (Some(h), Some(o)) if h.as_slice() != o => Err(Error::UserHandle),
        (Some(_), None) if allow_credentials.is_empty() => Err(Error::UserHandle),
        _ => Ok(()),
    }
}

/// [`check_identity`] then [`verify_signed_data`].
///
/// # Errors
/// The first [`Error`] check that failed.
pub fn verify_assertion(
    exp: &AssertionExpectation<'_>,
    record: &CredentialRecord<'_>,
    owner: Option<&[u8]>,
    allow_credentials: &[Vec<u8>],
    resp: &AssertionResponse,
) -> Result<AssertionOutcome, Error> {
    check_identity(resp, record.id, allow_credentials, owner)?;
    verify_signed_data(
        exp,
        record,
        &resp.client_data_json,
        &resp.authenticator_data,
        &resp.signature,
    )
}
