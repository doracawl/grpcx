//! One counterexample per authentication rule (WebAuthn §7.2).

use webauthn_l3::assertion::check_identity;
use webauthn_l3::soft::SoftAuthenticator;
use webauthn_l3::{
    AssertionExpectation, AssertionOutcome, AssertionResponse, CredentialPublicKey,
    CredentialRecord, Error, RegistrationResponse, SignCount, b64url, verify_assertion,
};

const RP: &str = "login.example.com";
const ORIGIN: &str = "https://login.example.com";
const CHALLENGE: [u8; 32] = [9; 32];

struct Setup {
    auth: SoftAuthenticator,
    id: Vec<u8>,
    key: CredentialPublicKey,
}

fn setup(f: impl FnOnce(&mut SoftAuthenticator)) -> Setup {
    let mut auth = SoftAuthenticator::new(ORIGIN);
    f(&mut auth);
    let reg = auth
        .register(&format!(
            r#"{{"rp":{{"id":"{RP}","name":"x"}},"user":{{"id":"dXNlcg","name":"u","displayName":"U"}},"challenge":"{}","pubKeyCredParams":[{{"type":"public-key","alg":-7}}]}}"#,
            b64url::encode(&[1; 32])
        ))
        .unwrap();
    let reg = RegistrationResponse::from_json(reg.as_bytes()).unwrap();
    let att = webauthn_l3::attestation::AttestationObject::parse(&reg.attestation_object).unwrap();
    let ad = webauthn_l3::auth_data::AuthenticatorData::parse(att.auth_data).unwrap();
    let key = ad.attested_credential_data.unwrap().public_key;
    Setup {
        auth,
        id: reg.raw_id,
        key,
    }
}

impl Setup {
    fn assert(&mut self, allow: &[Vec<u8>]) -> AssertionResponse {
        let list: Vec<String> = allow
            .iter()
            .map(|id| format!(r#"{{"type":"public-key","id":"{}"}}"#, b64url::encode(id)))
            .collect();
        let json = self
            .auth
            .authenticate(&format!(
                r#"{{"rpId":"{RP}","challenge":"{}","allowCredentials":[{}]}}"#,
                b64url::encode(&CHALLENGE),
                list.join(",")
            ))
            .unwrap();
        AssertionResponse::from_json(json.as_bytes()).unwrap()
    }

    fn verify(
        &self,
        r: &AssertionResponse,
        stored: u32,
        be: Option<bool>,
        uv: bool,
    ) -> Result<AssertionOutcome, Error> {
        let origins = vec![ORIGIN.to_string()];
        verify_assertion(
            &AssertionExpectation {
                rp_id: RP,
                origins: &origins,
                top_origins: &[],
                challenge: &CHALLENGE,
                user_verification_required: uv,
            },
            &CredentialRecord {
                id: &self.id,
                public_key: &self.key,
                sign_count: stored,
                backup_eligible: be,
            },
            Some(b"user"),
            std::slice::from_ref(&self.id),
            r,
        )
    }
}

#[test]
fn a_fresh_assertion_passes_and_counts() {
    let mut s = setup(|_| {});
    let r = s.assert(&[s.id.clone()]);
    let o = s.verify(&r, 1, Some(false), true).unwrap();
    assert_eq!(
        (o.sign_count, o.sign_count_status),
        (2, SignCount::Increased)
    );
    assert!(o.user_verified && !o.backup_eligible && !o.backup_state);
}

#[test]
fn sign_count_that_does_not_increase_is_reported_not_swallowed() {
    let mut s = setup(|_| {});
    let r = s.assert(&[s.id.clone()]);
    for stored in [2, 3, u32::MAX] {
        let o = s.verify(&r, stored, None, true).unwrap();
        assert_eq!(o.sign_count_status, SignCount::NotIncreased, "{stored}");
    }
    let mut zero = setup(|a| a.counter_step = 0);
    let r = zero.assert(&[zero.id.clone()]);
    assert_eq!(
        zero.verify(&r, 0, None, true).unwrap().sign_count_status,
        SignCount::Unused
    );
    // the authenticator stopped counting after the RP saw 5
    assert_eq!(
        zero.verify(&r, 5, None, true).unwrap().sign_count_status,
        SignCount::NotIncreased
    );
}

#[test]
fn flag_rules() {
    let mut s = setup(|a| a.user_present = false);
    let r = s.assert(&[s.id.clone()]);
    assert_eq!(
        s.verify(&r, 0, None, false).unwrap_err(),
        Error::UserPresent
    );

    let mut s = setup(|a| a.user_verified = false);
    let r = s.assert(&[s.id.clone()]);
    assert_eq!(
        s.verify(&r, 0, None, true).unwrap_err(),
        Error::UserVerified
    );
    assert!(s.verify(&r, 0, None, false).is_ok());

    let mut s = setup(|a| a.backup_state = true);
    let r = s.assert(&[s.id.clone()]);
    assert_eq!(s.verify(&r, 0, None, true).unwrap_err(), Error::BackupState);

    let mut s = setup(|a| a.backup_eligible = true);
    let r = s.assert(&[s.id.clone()]);
    assert_eq!(
        s.verify(&r, 0, Some(false), true).unwrap_err(),
        Error::BackupEligibility
    );
    assert!(s.verify(&r, 0, Some(true), true).is_ok());
    let mut s = setup(|_| {});
    let r = s.assert(&[s.id.clone()]);
    assert_eq!(
        s.verify(&r, 0, Some(true), true).unwrap_err(),
        Error::BackupEligibility
    );
}

#[test]
fn client_data_and_rp_rules() {
    let mut s = setup(|_| {});
    let r = s.assert(&[s.id.clone()]);
    let origins = vec![ORIGIN.to_string()];
    let run = |rp: &str, origin: &str, challenge: &[u8]| {
        let origins = vec![origin.to_string()];
        verify_assertion(
            &AssertionExpectation {
                rp_id: rp,
                origins: &origins,
                top_origins: &[],
                challenge,
                user_verification_required: true,
            },
            &CredentialRecord {
                id: &s.id,
                public_key: &s.key,
                sign_count: 0,
                backup_eligible: None,
            },
            None,
            &[s.id.clone()],
            &r,
        )
    };
    assert_eq!(
        run("example.com", ORIGIN, &CHALLENGE).unwrap_err(),
        Error::RpIdHash
    );
    assert_eq!(
        run(RP, "https://example.com", &CHALLENGE).unwrap_err(),
        Error::Origin
    );
    assert_eq!(run(RP, ORIGIN, &[9; 31]).unwrap_err(), Error::Challenge);
    assert_eq!(
        run(RP, ORIGIN, &[9; 8]).unwrap_err(),
        Error::ChallengeTooShort
    );
    let mut wrong_type = r.clone();
    wrong_type.client_data_json = String::from_utf8(r.client_data_json.clone())
        .unwrap()
        .replace("webauthn.get", "webauthn.create")
        .into_bytes();
    assert_eq!(
        s.verify(&wrong_type, 0, None, true).unwrap_err(),
        Error::ClientDataType
    );
    let _ = origins;
}

#[test]
fn data_and_signature_rules() {
    let mut s = setup(|_| {});
    let r = s.assert(&[s.id.clone()]);
    // every single-byte change of the signed data or signature fails
    for i in 0..r.authenticator_data.len() {
        let mut bad = r.clone();
        bad.authenticator_data[i] ^= 0x01;
        assert!(
            s.verify(&bad, 0, None, false).is_err(),
            "authenticatorData[{i}]"
        );
    }
    for i in 0..r.signature.len() {
        let mut bad = r.clone();
        bad.signature[i] ^= 0x01;
        assert!(s.verify(&bad, 0, None, false).is_err(), "signature[{i}]");
    }
    let mut bad = r.clone();
    let last = bad.signature.len() - 1;
    bad.signature[last] ^= 0x01;
    assert_eq!(s.verify(&bad, 0, None, true).unwrap_err(), Error::Signature);
    // an extra member in clientDataJSON keeps the JSON valid but breaks
    // the hash the signature covers
    let mut bad = r.clone();
    bad.client_data_json.pop();
    bad.client_data_json.extend_from_slice(br#","x":1}"#);
    assert_eq!(s.verify(&bad, 0, None, true).unwrap_err(), Error::Signature);
    let mut at = r.clone();
    at.authenticator_data[32] |= 0x40;
    assert!(matches!(
        s.verify(&at, 0, None, true).unwrap_err(),
        Error::AuthenticatorData | Error::Cbor(_)
    ));
    let mut long = r.clone();
    long.authenticator_data.push(0);
    assert_eq!(
        s.verify(&long, 0, None, true).unwrap_err(),
        Error::AuthenticatorData
    );
    let mut ed = r;
    ed.authenticator_data[32] |= 0x80;
    ed.authenticator_data.extend_from_slice(&[0xa0, 0xa0]);
    assert_eq!(
        s.verify(&ed, 0, None, true).unwrap_err(),
        Error::AuthenticatorData
    );
}

#[test]
fn identity_rules() {
    let mut s = setup(|_| {});
    let r = s.assert(&[]);
    let id = s.id.clone();
    assert_eq!(
        check_identity(&r, &id, std::slice::from_ref(&id), Some(b"user")),
        Ok(())
    );
    assert_eq!(
        check_identity(&r, &[0; 32], std::slice::from_ref(&id), Some(b"user")),
        Err(Error::CredentialIdMismatch)
    );
    assert_eq!(
        check_identity(&r, &id, &[vec![0; 32]], Some(b"user")),
        Err(Error::CredentialNotAllowed)
    );
    assert_eq!(
        check_identity(&r, &id, std::slice::from_ref(&id), Some(b"other")),
        Err(Error::UserHandle)
    );
    assert_eq!(check_identity(&r, &id, &[], Some(b"user")), Ok(()));
    assert_eq!(check_identity(&r, &id, &[], None), Err(Error::UserHandle));
    let mut anonymous = r.clone();
    anonymous.user_handle = None;
    assert_eq!(
        check_identity(&anonymous, &id, &[], Some(b"user")),
        Err(Error::UserHandle)
    );
    assert_eq!(
        check_identity(&anonymous, &id, std::slice::from_ref(&id), Some(b"user")),
        Ok(())
    );
}

#[test]
fn response_json_rules() {
    let mut s = setup(|_| {});
    let json = s
        .auth
        .authenticate(&format!(
            r#"{{"rpId":"{RP}","challenge":"{}"}}"#,
            b64url::encode(&CHALLENGE)
        ))
        .unwrap();
    assert!(AssertionResponse::from_json(json.as_bytes()).is_ok());
    let id = b64url::encode(&s.id);
    for (from, to, want) in [
        (
            r#""type":"public-key""#,
            r#""type":"x""#,
            Error::ResponseJson,
        ),
        (
            &format!(r#""id":"{id}""#)[..],
            r#""id":"AAAA""#,
            Error::ResponseJson,
        ),
        (r#""userHandle":""#, r#""userHandle":"="#, Error::Base64),
        (r#""signature":""#, r#""signature":"+"#, Error::Base64),
        (
            r#""authenticatorData""#,
            r#""authData""#,
            Error::ResponseJson,
        ),
    ] {
        let bad = json.replacen(from, to, 1);
        assert_ne!(bad, json, "{from}");
        assert_eq!(
            AssertionResponse::from_json(bad.as_bytes()).unwrap_err(),
            want,
            "{from}"
        );
    }
    let null_handle = json.replacen(r#""userHandle":""#, r#""userHandle":null,"u":""#, 1);
    assert_eq!(
        AssertionResponse::from_json(null_handle.as_bytes())
            .unwrap()
            .user_handle,
        None
    );
}
