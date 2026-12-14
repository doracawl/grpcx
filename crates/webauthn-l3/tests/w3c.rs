//! Every example of W3C WebAuthn Level 3 §16 run through registration
//! and authentication.

mod w3c_vectors;

use w3c_vectors::{ALL, Vector};
use webauthn_l3::assertion::verify_signed_data;
use webauthn_l3::attestation::AttestationObject;
use webauthn_l3::auth_data::AuthenticatorData;
use webauthn_l3::{
    AssertionExpectation, AttestationType, CoseAlgorithm, CredentialRecord, Error,
    RegistrationExpectation, RegistrationResponse, SignCount, verify_registration,
};

const ALGS: &[CoseAlgorithm] = &[
    CoseAlgorithm::Es256,
    CoseAlgorithm::Es384,
    CoseAlgorithm::EdDsa,
    CoseAlgorithm::Rs256,
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn origins() -> Vec<String> {
    vec!["https://example.org".into()]
}

fn tops() -> Vec<String> {
    vec!["https://example.com".into()]
}

fn register(v: &Vector) -> Result<webauthn_l3::RegisteredCredential, Error> {
    let (o, t) = (origins(), tops());
    let challenge = hex(v.registration.challenge);
    let exp = RegistrationExpectation {
        rp_id: "example.org",
        origins: &o,
        top_origins: &t,
        challenge: &challenge,
        user_verification_required: false,
        user_presence_required: true,
        algorithms: ALGS,
    };
    verify_registration(
        &exp,
        &RegistrationResponse {
            raw_id: hex(v.registration.credential_id),
            client_data_json: hex(v.registration.client_data_json),
            attestation_object: hex(v.registration.attestation_object),
            transports: vec![],
        },
    )
}

fn authenticate(v: &Vector) -> Result<webauthn_l3::AssertionOutcome, Error> {
    let att_bytes = hex(v.registration.attestation_object);
    let att = AttestationObject::parse(&att_bytes).unwrap();
    let ad = AuthenticatorData::parse(att.auth_data)?;
    let acd = ad.attested_credential_data.unwrap();
    let (o, t) = (origins(), tops());
    let challenge = hex(v.authentication.challenge);
    let exp = AssertionExpectation {
        rp_id: "example.org",
        origins: &o,
        top_origins: &t,
        challenge: &challenge,
        user_verification_required: false,
    };
    let record = CredentialRecord {
        id: acd.credential_id,
        public_key: &acd.public_key,
        sign_count: ad.sign_count,
        backup_eligible: Some(ad.flags.backup_eligible()),
    };
    verify_signed_data(
        &exp,
        &record,
        &hex(v.authentication.client_data_json),
        &hex(v.authentication.authenticator_data),
        &hex(v.authentication.signature),
    )
}

#[test]
fn every_vector_is_listed() {
    assert_eq!(ALL.len(), 15);
}

#[test]
fn none_and_self_attestation_register_and_authenticate() {
    let c = register(&w3c_vectors::S16_2).unwrap();
    assert_eq!(c.attestation, AttestationType::None);
    assert_eq!(c.id, hex(w3c_vectors::S16_2.registration.credential_id));
    assert_eq!(c.aaguid.to_vec(), hex("8446ccb9ab1db374750b2367ff6f3a1f"));
    assert_eq!(c.public_key.algorithm(), CoseAlgorithm::Es256);
    assert!(c.backup_eligible && c.backup_state && !c.user_verified);
    assert_eq!(
        c.public_key.to_cose(),
        c.public_key_cose,
        "re-encoding the vector's COSE key gives the same bytes"
    );
    let a = authenticate(&w3c_vectors::S16_2).unwrap();
    assert_eq!(a.sign_count_status, SignCount::Unused);

    let c = register(&w3c_vectors::S16_3).unwrap();
    assert_eq!(c.attestation, AttestationType::SelfAttestation);
    assert!(c.user_verified);
    authenticate(&w3c_vectors::S16_3).unwrap();
}

#[test]
fn cross_origin_needs_an_accepted_top_origin() {
    // §16.4 sets crossOrigin without topOrigin: refused, since the top
    // origin cannot be checked
    assert_eq!(register(&w3c_vectors::S16_4).unwrap_err(), Error::TopOrigin);
    assert_eq!(
        authenticate(&w3c_vectors::S16_4).unwrap_err(),
        Error::TopOrigin
    );
    // §16.5 names https://example.com, which these tests accept
    register(&w3c_vectors::S16_5).unwrap();
    authenticate(&w3c_vectors::S16_5).unwrap();
}

#[test]
fn credential_id_of_1023_bytes_is_the_longest_accepted() {
    // §16.6 uses the maximum length; 1024 bytes is refused in
    // registration_rules.rs
    let c = register(&w3c_vectors::S16_6).unwrap();
    assert_eq!(c.id.len(), 1023);
    authenticate(&w3c_vectors::S16_6).unwrap();
}

#[test]
fn certificate_attestation_is_refused_by_name() {
    let unsupported = |v: &Vector, name: &str| {
        assert_eq!(
            register(v).unwrap_err(),
            Error::UnsupportedAttestation(name.into()),
            "§{}",
            v.section
        );
    };
    for v in [
        &w3c_vectors::S16_7,
        &w3c_vectors::S16_8,
        &w3c_vectors::S16_10,
        &w3c_vectors::S16_11,
    ] {
        unsupported(v, "packed with x5c");
    }
    unsupported(&w3c_vectors::S16_13, "tpm");
    unsupported(&w3c_vectors::S16_14, "android-key");
    unsupported(&w3c_vectors::S16_15, "apple");
    unsupported(&w3c_vectors::S16_16, "fido-u2f");
}

#[test]
fn unimplemented_algorithms_are_named() {
    // ES512 (-36) and Ed448 (-53, RFC 9864) are refused while reading
    // the credential key
    assert_eq!(
        register(&w3c_vectors::S16_9).unwrap_err(),
        Error::UnsupportedAlgorithm(-36)
    );
    assert_eq!(
        register(&w3c_vectors::S16_12).unwrap_err(),
        Error::UnsupportedAlgorithm(-53)
    );
}

#[test]
fn assertions_verify_for_every_implemented_algorithm() {
    for (v, alg) in [
        (&w3c_vectors::S16_7, CoseAlgorithm::Es256),
        (&w3c_vectors::S16_8, CoseAlgorithm::Es384),
        (&w3c_vectors::S16_10, CoseAlgorithm::Rs256),
        (&w3c_vectors::S16_11, CoseAlgorithm::EdDsa),
        (&w3c_vectors::S16_13, CoseAlgorithm::Es256),
        (&w3c_vectors::S16_14, CoseAlgorithm::Es256),
        (&w3c_vectors::S16_15, CoseAlgorithm::Es256),
        (&w3c_vectors::S16_16, CoseAlgorithm::Es256),
    ] {
        let att_bytes = hex(v.registration.attestation_object);
        let att = AttestationObject::parse(&att_bytes).unwrap();
        let ad = AuthenticatorData::parse(att.auth_data).unwrap();
        assert_eq!(
            ad.attested_credential_data.unwrap().public_key.algorithm(),
            alg,
            "§{}",
            v.section
        );
        authenticate(v).unwrap_or_else(|e| panic!("§{}: {e}", v.section));
    }
}

#[test]
fn a_changed_signature_byte_fails_every_vector() {
    for v in [
        &w3c_vectors::S16_2,
        &w3c_vectors::S16_8,
        &w3c_vectors::S16_10,
        &w3c_vectors::S16_11,
    ] {
        let mut sig = hex(v.authentication.signature);
        let mid = sig.len() / 2;
        sig[mid] ^= 0x01;
        let sig_hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        let changed = Vector {
            authentication: w3c_vectors::Authentication {
                signature: Box::leak(sig_hex.into_boxed_str()),
                ..v.authentication
            },
            registration: w3c_vectors::Registration { ..v.registration },
            ..*v
        };
        assert_eq!(
            authenticate(&changed).unwrap_err(),
            Error::Signature,
            "§{}",
            v.section
        );
    }
}
