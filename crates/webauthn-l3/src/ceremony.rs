//! Passkey registration and login as start / finish pairs. `start`
//! returns the options JSON for the browser and a pending state the
//! caller keeps (see [`crate::store`] for its JSON form); `finish`
//! takes the browser's `toJSON()` output and that state.
//!
//! The pending state decides what `finish` accepts: the challenge, the
//! user verification requirement and, for a login, the credentials and
//! their public keys. The caller must therefore
//!
//! - keep it on the server, never in a cookie, form field or token the
//!   client can change (it carries no MAC);
//! - use it once: delete it before or when calling `finish`, so the
//!   same assertion cannot be finished twice;
//! - expire it, for example with the store's time-to-live set to the
//!   options' `timeout`.

use crate::assertion::{
    AssertionExpectation, AssertionResponse, CredentialRecord, SignCount, check_identity,
    verify_signed_data,
};
use crate::cose::CoseAlgorithm;
use crate::options::{
    CreationOptions, CredentialDescriptor, RequestOptions, ResidentKey, UserVerification,
    new_challenge,
};
use crate::registration::{RegistrationExpectation, RegistrationResponse, verify_registration};
use crate::Error;
pub use crate::passkey::Passkey;
use alloc::string::String;
use alloc::vec::Vec;

/// A relying party's fixed settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    /// The RP ID: a registrable domain suffix of the origins.
    pub id: String,
    /// `rp.name` shown by the browser.
    pub name: String,
    /// Accepted origins, exact match (e.g. `https://login.example.com`).
    pub origins: Vec<String>,
    /// Accepted top origins for calls from a cross-origin iframe; empty
    /// refuses such calls.
    pub top_origins: Vec<String>,
    /// Required for registration and login unless changed.
    pub user_verification: UserVerification,
    /// `residentKey` asked for at registration.
    pub resident_key: ResidentKey,
    /// Algorithms offered, most preferred first.
    pub algorithms: Vec<CoseAlgorithm>,
    /// `timeout` sent to the browser.
    pub timeout_ms: Option<u32>,
}

/// State kept between [`RelyingParty::start_registration`] and
/// [`RelyingParty::finish_registration`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRegistration {
    /// The challenge sent.
    pub challenge: Vec<u8>,
    /// `user.id` sent.
    pub user_id: Vec<u8>,
    /// The UV requirement in force.
    pub user_verification: UserVerification,
    /// The algorithms offered.
    pub algorithms: Vec<CoseAlgorithm>,
    /// Credential IDs that must not be registered again.
    pub exclude: Vec<Vec<u8>>,
}

/// State kept between [`RelyingParty::start_authentication`] and
/// [`RelyingParty::finish_authentication`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAuthentication {
    /// The challenge sent.
    pub challenge: Vec<u8>,
    /// The UV requirement in force.
    pub user_verification: UserVerification,
    /// The credentials offered in `allowCredentials`.
    pub credentials: Vec<Passkey>,
}

/// A verified login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationResult {
    /// The credential that signed.
    pub credential_id: Vec<u8>,
    /// UV was set.
    pub user_verified: bool,
    /// The counter the authenticator reported.
    pub sign_count: u32,
    /// How it compares with the stored counter. On
    /// [`SignCount::NotIncreased`] the authenticator may be a clone;
    /// refusing the login is the caller's decision.
    pub sign_count_status: SignCount,
    /// BE was set.
    pub backup_eligible: bool,
    /// BS was set.
    pub backup_state: bool,
}

impl AuthenticationResult {
    /// True when the stored counter is non-zero and the new one is not
    /// greater (§6.1.1). Stored 0 and new 0 is an authenticator without
    /// a counter, as synced passkeys are, and is not a regression.
    pub fn counter_regressed(&self) -> bool {
        self.sign_count_status == SignCount::NotIncreased
    }
}

impl RelyingParty {
    /// A relying party with one origin, UV required, resident key
    /// preferred, ES256 / EdDSA / ES384 / RS256 offered and a 5-minute
    /// timeout.
    pub fn new(id: &str, name: &str, origin: &str) -> Self {
        RelyingParty {
            id: id.into(),
            name: name.into(),
            origins: alloc::vec![origin.into()],
            top_origins: Vec::new(),
            user_verification: UserVerification::Required,
            resident_key: ResidentKey::Preferred,
            algorithms: alloc::vec![
                CoseAlgorithm::Es256,
                CoseAlgorithm::EdDsa,
                CoseAlgorithm::Es384,
                CoseAlgorithm::Rs256,
            ],
            timeout_ms: Some(300_000),
        }
    }

    /// Begin registering a credential for `user_id`. `exclude` lists the
    /// user's existing credential IDs.
    ///
    /// # Errors
    /// [`Error::Random`].
    pub fn start_registration(
        &self,
        user_id: &[u8],
        name: &str,
        display_name: &str,
        exclude: &[Vec<u8>],
    ) -> Result<(String, PendingRegistration), Error> {
        let challenge = new_challenge()?.to_vec();
        let options = CreationOptions {
            rp_id: self.id.clone(),
            rp_name: self.name.clone(),
            user_id: user_id.to_vec(),
            user_name: name.into(),
            user_display_name: display_name.into(),
            challenge: challenge.clone(),
            algorithms: self.algorithms.clone(),
            timeout_ms: self.timeout_ms,
            exclude_credentials: exclude
                .iter()
                .map(|id| CredentialDescriptor {
                    id: id.clone(),
                    transports: Vec::new(),
                })
                .collect(),
            resident_key: self.resident_key,
            user_verification: self.user_verification,
        };
        let pending = PendingRegistration {
            challenge,
            user_id: user_id.to_vec(),
            user_verification: self.user_verification,
            algorithms: self.algorithms.clone(),
            exclude: exclude.to_vec(),
        };
        Ok((options.to_json()?, pending))
    }

    /// Check the browser's `RegistrationResponseJSON` against `pending`.
    /// Accepts attestation `none` and `packed` self attestation.
    ///
    /// The caller must still refuse a credential ID that is already
    /// registered to any user (§7.1): `pending.exclude` only covers this
    /// user's credentials, and `none` attestation proves nothing about
    /// who holds the key.
    ///
    /// # Errors
    /// Any [`Error`] of [`RegistrationResponse::from_json`] or
    /// [`verify_registration`], or [`Error::CredentialExcluded`].
    pub fn finish_registration(
        &self,
        credential_json: &[u8],
        pending: &PendingRegistration,
    ) -> Result<Passkey, Error> {
        let resp = RegistrationResponse::from_json(credential_json)?;
        let exp = RegistrationExpectation {
            rp_id: &self.id,
            origins: &self.origins,
            top_origins: &self.top_origins,
            challenge: &pending.challenge,
            user_verification_required: pending.user_verification == UserVerification::Required,
            user_presence_required: true,
            algorithms: &pending.algorithms,
        };
        let c = verify_registration(&exp, &resp)?;
        if pending.exclude.contains(&c.id) {
            return Err(Error::CredentialExcluded);
        }
        Ok(Passkey {
            id: c.id,
            public_key: c.public_key,
            sign_count: c.sign_count,
            user_verified: c.user_verified,
            backup_eligible: c.backup_eligible,
            backup_state: c.backup_state,
            user_id: Some(pending.user_id.clone()),
            transports: c.transports,
        })
    }

    /// Begin a login with one of `passkeys`. An empty list asks the
    /// browser for a discoverable credential; finish that with
    /// [`RelyingParty::finish_discoverable_authentication`].
    ///
    /// # Errors
    /// [`Error::Random`].
    pub fn start_authentication(
        &self,
        passkeys: &[Passkey],
    ) -> Result<(String, PendingAuthentication), Error> {
        let challenge = new_challenge()?.to_vec();
        let options = RequestOptions {
            rp_id: self.id.clone(),
            challenge: challenge.clone(),
            timeout_ms: self.timeout_ms,
            allow_credentials: passkeys
                .iter()
                .map(|p| CredentialDescriptor {
                    id: p.id.clone(),
                    transports: p.transports.clone(),
                })
                .collect(),
            user_verification: self.user_verification,
        };
        let pending = PendingAuthentication {
            challenge,
            user_verification: self.user_verification,
            credentials: passkeys.to_vec(),
        };
        Ok((options.to_json()?, pending))
    }

    /// Check the browser's `AuthenticationResponseJSON` against
    /// `pending`. The credential must be one of those offered, and is
    /// checked as it was when the login started: its key, counter and
    /// BE flag come from `pending`. To check against the credential as
    /// stored now (it may have been deleted, or its counter moved by a
    /// parallel login), look it up by [`credential_id`] and use
    /// [`RelyingParty::finish_authentication_with`].
    ///
    /// # Errors
    /// [`Error::UnknownCredential`] or any [`Error`] of the §7.2 checks.
    pub fn finish_authentication(
        &self,
        credential_json: &[u8],
        pending: &PendingAuthentication,
    ) -> Result<AuthenticationResult, Error> {
        let resp = AssertionResponse::from_json(credential_json)?;
        let passkey = pending
            .credentials
            .iter()
            .find(|p| p.id == resp.raw_id)
            .ok_or(Error::UnknownCredential)?;
        self.finish_with(&resp, pending, passkey)
    }

    /// Like [`RelyingParty::finish_authentication`], but checks the
    /// assertion against `current`, the caller's present record of the
    /// credential, which must be one of those offered at start.
    ///
    /// # Errors
    /// As [`RelyingParty::finish_authentication`].
    pub fn finish_authentication_with(
        &self,
        credential_json: &[u8],
        pending: &PendingAuthentication,
        current: &Passkey,
    ) -> Result<AuthenticationResult, Error> {
        if !pending.credentials.iter().any(|p| p.id == current.id) {
            return Err(Error::UnknownCredential);
        }
        let resp = AssertionResponse::from_json(credential_json)?;
        self.finish_with(&resp, pending, current)
    }

    /// Finish a login started with an empty credential list: the caller
    /// looks up `passkey` by [`credential_id`] of the response.
    ///
    /// # Errors
    /// As [`RelyingParty::finish_authentication`]; [`Error::UserHandle`]
    /// when the response has no user handle or it is not `passkey`'s.
    pub fn finish_discoverable_authentication(
        &self,
        credential_json: &[u8],
        pending: &PendingAuthentication,
        passkey: &Passkey,
    ) -> Result<AuthenticationResult, Error> {
        if !pending.credentials.is_empty() {
            return Err(Error::UnknownCredential);
        }
        let resp = AssertionResponse::from_json(credential_json)?;
        self.finish_with(&resp, pending, passkey)
    }

    fn finish_with(
        &self,
        resp: &AssertionResponse,
        pending: &PendingAuthentication,
        passkey: &Passkey,
    ) -> Result<AuthenticationResult, Error> {
        let allowed: Vec<Vec<u8>> = pending.credentials.iter().map(|p| p.id.clone()).collect();
        check_identity(resp, &passkey.id, &allowed, passkey.user_id.as_deref())?;
        let exp = AssertionExpectation {
            rp_id: &self.id,
            origins: &self.origins,
            top_origins: &self.top_origins,
            challenge: &pending.challenge,
            user_verification_required: pending.user_verification == UserVerification::Required,
        };
        let record = CredentialRecord {
            id: &passkey.id,
            public_key: &passkey.public_key,
            sign_count: passkey.sign_count,
            backup_eligible: Some(passkey.backup_eligible),
        };
        let o = verify_signed_data(
            &exp,
            &record,
            &resp.client_data_json,
            &resp.authenticator_data,
            &resp.signature,
        )?;
        Ok(AuthenticationResult {
            credential_id: passkey.id.clone(),
            user_verified: o.user_verified,
            sign_count: o.sign_count,
            sign_count_status: o.sign_count_status,
            backup_eligible: o.backup_eligible,
            backup_state: o.backup_state,
        })
    }
}

/// The credential ID (`rawId`) of an `AuthenticationResponseJSON`, for
/// looking up the passkey of a discoverable login.
///
/// # Errors
/// [`Error::ResponseJson`] or [`Error::Base64`].
pub fn credential_id(credential_json: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(AssertionResponse::from_json(credential_json)?.raw_id)
}
