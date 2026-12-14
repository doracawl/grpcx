//! Samples recorded from real browsers and authenticators, taken from
//! py_webauthn's tests, through the `toJSON()` readers and the checks.

mod py_webauthn_samples;

use py_webauthn_samples::*;
use webauthn_l3::{
    AssertionExpectation, AssertionResponse, AttestationType, CoseAlgorithm, CredentialPublicKey,
    CredentialRecord, Error, RegistrationExpectation, RegistrationResponse, SignCount, b64url,
    verify_assertion, verify_registration,
};

const ALGS: &[CoseAlgorithm] = &[
    CoseAlgorithm::Es256,
    CoseAlgorithm::EdDsa,
    CoseAlgorithm::Rs256,
];

fn register(s: &Sample) -> Result<webauthn_l3::RegisteredCredential, Error> {
    let origins = vec!["http://localhost:5000".to_string()];
    let challenge = b64url::decode(s.challenge).unwrap();
    verify_registration(
        &RegistrationExpectation {
            rp_id: "localhost",
            origins: &origins,
            top_origins: &[],
            challenge: &challenge,
            user_verification_required: false,
            user_presence_required: true,
            algorithms: ALGS,
        },
        &RegistrationResponse::from_json(s.credential.as_bytes())?,
    )
}

fn authenticate(s: &Sample, uv: bool) -> Result<webauthn_l3::AssertionOutcome, Error> {
    let origins = vec!["http://localhost:5000".to_string()];
    let challenge = b64url::decode(s.challenge).unwrap();
    let key =
        CredentialPublicKey::from_cose(&b64url::decode(s.credential_public_key.unwrap()).unwrap())?;
    let resp = AssertionResponse::from_json(s.credential.as_bytes())?;
    verify_assertion(
        &AssertionExpectation {
            rp_id: "localhost",
            origins: &origins,
            top_origins: &[],
            challenge: &challenge,
            user_verification_required: uv,
        },
        &CredentialRecord {
            id: &resp.raw_id,
            public_key: &key,
            sign_count: s.sign_count,
            backup_eligible: Some(false),
        },
        resp.user_handle.as_deref(),
        std::slice::from_ref(&resp.raw_id),
        &resp,
    )
}

#[test]
fn none_registration_from_a_browser() {
    let c = register(&REG_NONE_ES256).unwrap();
    assert_eq!(c.attestation, AttestationType::None);
    assert_eq!(c.aaguid, [0; 16]);
    assert_eq!(c.sign_count, 23);
    assert!(!c.backup_eligible && !c.backup_state);
    assert_eq!(
        b64url::encode(&c.public_key_cose),
        "pQECAyYgASFYIEhW1CRfuNlIN6XTPKw0RbvzeaIlRMrDwwep-uq_-3WQIlgg1FZwd_RZRsqS_qgKCDvcVh7ScoKNo3w5h5fv3ihUSww"
    );
}

#[test]
fn packed_attestation_with_a_certificate_is_refused() {
    for s in [&REG_PACKED_X5C_YUBIKEY, &REG_PACKED_X5C_OKP] {
        assert_eq!(
            register(s).unwrap_err(),
            Error::UnsupportedAttestation("packed with x5c".into())
        );
    }
}

#[test]
fn assertions_from_browsers_verify() {
    let o = authenticate(&AUTH_ES256, false).unwrap();
    assert_eq!(
        (o.sign_count, o.sign_count_status),
        (78, SignCount::Increased)
    );
    assert!(!o.user_verified);
    let o = authenticate(&AUTH_RS256, true).unwrap();
    assert_eq!(o.sign_count, 1);
    assert!(o.user_verified);
    assert!(matches!(
        CredentialPublicKey::from_cose(
            &b64url::decode(AUTH_RS256.credential_public_key.unwrap()).unwrap()
        ),
        Ok(CredentialPublicKey::Rs256 { .. })
    ));
    let o = authenticate(&AUTH_EDDSA, false).unwrap();
    assert_eq!(o.sign_count, 7);
}

#[test]
fn assertions_that_must_fail() {
    assert_eq!(
        authenticate(&AUTH_WRONG_KEY, true).unwrap_err(),
        Error::Signature
    );
    assert_eq!(
        authenticate(&AUTH_UV_CLEAR, true).unwrap_err(),
        Error::UserVerified
    );
    let mut stale = AUTH_ES256;
    stale.sign_count = 78;
    assert_eq!(
        authenticate(&stale, false).unwrap().sign_count_status,
        SignCount::NotIncreased
    );
}
