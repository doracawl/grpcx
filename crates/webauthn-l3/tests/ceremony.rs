//! The start / finish API, its stored JSON forms and the fixed vectors.

use webauthn_l3::soft::SoftAuthenticator;
use webauthn_l3::{
    CredentialPublicKey, Error, Passkey, PendingAuthentication, PendingRegistration, RelyingParty,
    SignCount, UserVerification, b64url, cbor, vectors,
};

const ORIGIN: &str = "https://login.example.com";

fn rp() -> RelyingParty {
    RelyingParty::new("example.com", "Example", ORIGIN)
}

// register through the JSON round trip a caller with a store would make
fn enroll(
    rp: &RelyingParty,
    a: &mut SoftAuthenticator,
    exclude: &[Vec<u8>],
) -> Result<Passkey, Error> {
    let (options, pending) = rp.start_registration(b"user-1", "alice", "Alice", exclude)?;
    let pending = PendingRegistration::from_json(pending.to_json().as_bytes())?;
    let answer = a.register(&options)?;
    rp.finish_registration(answer.as_bytes(), &pending)
}

#[test]
fn register_then_log_in_twice() {
    let rp = rp();
    let mut a = SoftAuthenticator::new(ORIGIN);
    let mut pk = enroll(&rp, &mut a, &[]).unwrap();
    assert_eq!(pk.user_id.as_deref(), Some(&b"user-1"[..]));
    assert_eq!(pk.sign_count, 1);
    assert_eq!(pk.transports, vec!["internal".to_string()]);
    let pk2 = Passkey::from_json(pk.to_json().as_bytes()).unwrap();
    assert_eq!(pk2, pk);

    for expected in [2, 3] {
        let (options, pending) = rp.start_authentication(std::slice::from_ref(&pk)).unwrap();
        let pending = PendingAuthentication::from_json(pending.to_json().as_bytes()).unwrap();
        let answer = a.authenticate(&options).unwrap();
        let res = rp
            .finish_authentication(answer.as_bytes(), &pending)
            .unwrap();
        assert_eq!(res.credential_id, pk.id);
        assert_eq!(res.sign_count, expected);
        assert!(res.user_verified && !res.counter_regressed());
        assert!(pk.update(&res));
        assert_eq!(pk.sign_count, expected);
    }
}

#[test]
fn counter_regression_is_left_to_the_caller() {
    let rp = rp();
    let mut a = SoftAuthenticator::new(ORIGIN);
    let mut pk = enroll(&rp, &mut a, &[]).unwrap();
    pk.sign_count = 50;
    let (options, pending) = rp.start_authentication(std::slice::from_ref(&pk)).unwrap();
    let answer = a.authenticate(&options).unwrap();
    let res = rp
        .finish_authentication(answer.as_bytes(), &pending)
        .unwrap();
    assert!(res.counter_regressed());
    assert_eq!(res.sign_count_status, SignCount::NotIncreased);
    // the stored counter never moves back
    assert!(!pk.update(&res));
    assert_eq!(pk.sign_count, 50);
}

#[test]
fn finish_refuses_what_start_did_not_offer() {
    let rp = rp();
    let mut a = SoftAuthenticator::new(ORIGIN);
    let first = enroll(&rp, &mut a, &[]).unwrap();
    // an excluded credential: the soft authenticator refuses like a
    // browser would, and finish refuses if one gets through anyway
    assert_eq!(
        enroll(&rp, &mut a, std::slice::from_ref(&first.id)).unwrap_err(),
        Error::CredentialExcluded
    );
    let (options, mut pending) = rp.start_registration(b"user-1", "a", "A", &[]).unwrap();
    let answer = a.register(&options).unwrap();
    let new_id = webauthn_l3::RegistrationResponse::from_json(answer.as_bytes())
        .unwrap()
        .raw_id;
    pending.exclude.push(new_id);
    assert_eq!(
        rp.finish_registration(answer.as_bytes(), &pending)
            .unwrap_err(),
        Error::CredentialExcluded
    );

    // an answer from a credential that was not offered
    let mut other = SoftAuthenticator::new(ORIGIN);
    let second = enroll(&rp, &mut other, &[]).unwrap();
    let (_, pending) = rp
        .start_authentication(std::slice::from_ref(&first))
        .unwrap();
    let (options2, _) = rp
        .start_authentication(std::slice::from_ref(&second))
        .unwrap();
    let answer = other.authenticate(&options2).unwrap();
    assert_eq!(
        rp.finish_authentication(answer.as_bytes(), &pending)
            .unwrap_err(),
        Error::UnknownCredential
    );
    // an answer to another challenge
    let (options_a, _) = rp
        .start_authentication(std::slice::from_ref(&first))
        .unwrap();
    let (_, pending_b) = rp
        .start_authentication(std::slice::from_ref(&first))
        .unwrap();
    let answer = a.authenticate(&options_a).unwrap();
    assert_eq!(
        rp.finish_authentication(answer.as_bytes(), &pending_b)
            .unwrap_err(),
        Error::Challenge
    );
    // UV is required by default
    let mut no_uv = SoftAuthenticator::new(ORIGIN);
    no_uv.user_verified = false;
    assert_eq!(
        enroll(&rp, &mut no_uv, &[]).unwrap_err(),
        Error::UserVerified
    );
    let mut lax = rp.clone();
    lax.user_verification = UserVerification::Preferred;
    assert!(enroll(&lax, &mut no_uv, &[]).is_ok());
}

#[test]
fn discoverable_login() {
    let rp = rp();
    let mut a = SoftAuthenticator::new(ORIGIN);
    let pk = enroll(&rp, &mut a, &[]).unwrap();
    let (options, pending) = rp.start_authentication(&[]).unwrap();
    assert!(options.contains(r#""allowCredentials":[]"#));
    let answer = a.authenticate(&options).unwrap();
    assert_eq!(
        webauthn_l3::credential_id(answer.as_bytes()).unwrap(),
        pk.id
    );
    let res = rp
        .finish_discoverable_authentication(answer.as_bytes(), &pending, &pk)
        .unwrap();
    assert_eq!(res.credential_id, pk.id);
    let mut stranger = pk.clone();
    stranger.user_id = Some(b"user-2".to_vec());
    assert_eq!(
        rp.finish_discoverable_authentication(answer.as_bytes(), &pending, &stranger)
            .unwrap_err(),
        Error::UserHandle
    );
}

#[test]
fn options_json_has_the_webauthn_shape() {
    let rp = rp();
    let (json, pending) = rp
        .start_registration(b"\x00\xff", "a\"b", "A\nB", &[vec![1, 2, 3]])
        .unwrap();
    let ch = b64url::encode(&pending.challenge);
    assert_eq!(pending.challenge.len(), 32);
    assert_eq!(
        json,
        format!(
            r#"{{"rp":{{"id":"example.com","name":"Example"}},"user":{{"id":"AP8","name":"a\"b","displayName":"A\nB"}},"challenge":"{ch}","pubKeyCredParams":[{{"type":"public-key","alg":-7}},{{"type":"public-key","alg":-8}},{{"type":"public-key","alg":-35}},{{"type":"public-key","alg":-257}}],"timeout":300000,"excludeCredentials":[{{"type":"public-key","id":"AQID"}}],"authenticatorSelection":{{"residentKey":"preferred","requireResidentKey":false,"userVerification":"required"}},"attestation":"none"}}"#
        )
    );
    let (_, p2) = rp.start_registration(b"u", "a", "A", &[]).unwrap();
    assert_ne!(p2.challenge, pending.challenge);
    let mut pk = enroll(&rp, &mut SoftAuthenticator::new(ORIGIN), &[]).unwrap();
    pk.transports = vec!["usb".into(), "nfc".into()];
    let (json, pending) = rp.start_authentication(std::slice::from_ref(&pk)).unwrap();
    assert_eq!(
        json,
        format!(
            r#"{{"challenge":"{}","timeout":300000,"rpId":"example.com","allowCredentials":[{{"type":"public-key","id":"{}","transports":["usb","nfc"]}}],"userVerification":"required"}}"#,
            b64url::encode(&pending.challenge),
            b64url::encode(&pk.id)
        )
    );
}

#[test]
fn stored_json_is_versioned_and_strict() {
    let rp = rp();
    let pk = enroll(&rp, &mut SoftAuthenticator::new(ORIGIN), &[]).unwrap();
    let json = pk.to_json();
    assert!(json.starts_with(r#"{"v":1,"#));
    for (from, to) in [
        (r#""v":1"#, r#""v":2"#),
        (r#""v":1,"#, ""),
        (r#""signCount":1"#, r#""signCount":-1"#),
        (r#""signCount":1"#, r#""signCount":4294967296"#),
        (r#""signCount":1"#, r#""signCount":1.0"#),
        (r#""userVerified":true"#, r#""userVerified":1"#),
        (r#""transports":["internal"]"#, r#""transports":[1]"#),
        (r#""userId":""#, r#""userId":"="#),
    ] {
        let bad = json.replacen(from, to, 1);
        assert_ne!(bad, json, "{from}");
        assert_eq!(
            Passkey::from_json(bad.as_bytes()).unwrap_err(),
            Error::StoredJson,
            "{from}"
        );
    }
    let no_user = json.replacen(
        &format!(r#""userId":"{}""#, b64url::encode(b"user-1")),
        r#""userId":null"#,
        1,
    );
    assert_eq!(
        Passkey::from_json(no_user.as_bytes()).unwrap().user_id,
        None
    );

    let (_, pr) = rp
        .start_registration(b"u", "a", "A", &[vec![5; 16]])
        .unwrap();
    assert_eq!(
        PendingRegistration::from_json(pr.to_json().as_bytes()).unwrap(),
        pr
    );
    let bad = pr.to_json().replacen("-257", "-36", 1);
    assert_eq!(
        PendingRegistration::from_json(bad.as_bytes()).unwrap_err(),
        Error::StoredJson
    );
    let bad = pr.to_json().replacen("required", "always", 1);
    assert_eq!(
        PendingRegistration::from_json(bad.as_bytes()).unwrap_err(),
        Error::StoredJson
    );
    let (_, pa) = rp.start_authentication(&[pk.clone(), pk]).unwrap();
    assert_eq!(
        PendingAuthentication::from_json(pa.to_json().as_bytes()).unwrap(),
        pa
    );
}

#[test]
fn passkey_from_existing_cose_keys() {
    // EC2 P-256, from the W3C §16.2 vector
    let ec2 = vectors_cose();
    let pk = Passkey::from_parts(vec![1; 16], &ec2, 7, true, true, false).unwrap();
    assert!(matches!(pk.public_key, CredentialPublicKey::Es256 { .. }));
    assert_eq!(pk.public_key.to_cose(), ec2);
    // RSA 2048 with e = 65537
    let n: Vec<u8> = std::iter::once(0xc1)
        .chain(std::iter::repeat_n(0x5b, 255))
        .collect();
    let rsa = cbor::encode(&cbor::Value::Map(vec![
        (cbor::Value::Unsigned(1), cbor::Value::Unsigned(3)),
        (cbor::Value::Unsigned(3), cbor::Value::Negative(256)),
        (cbor::Value::Negative(0), cbor::Value::Bytes(&n)),
        (cbor::Value::Negative(1), cbor::Value::Bytes(&[1, 0, 1])),
    ]));
    let pk = Passkey::from_parts(vec![2; 16], &rsa, 0, false, false, false).unwrap();
    assert_eq!(
        pk.public_key,
        CredentialPublicKey::Rs256 {
            n: n.clone(),
            e: vec![1, 0, 1]
        }
    );
    assert_eq!(Passkey::from_json(pk.to_json().as_bytes()).unwrap(), pk);
    assert_eq!(
        Passkey::from_parts(vec![3], &rsa[..rsa.len() - 1], 0, false, false, false).unwrap_err(),
        Error::Cbor(cbor::CborError::Truncated)
    );
}

fn vectors_cose() -> Vec<u8> {
    let pk = Passkey::from_json(vectors::PASSKEY.as_bytes()).unwrap();
    pk.public_key.to_cose()
}

#[test]
fn fixed_vectors_verify() {
    let rp = RelyingParty::new(vectors::RP_ID, "Example", vectors::ORIGIN);
    let pending = PendingRegistration::from_json(vectors::PENDING_REGISTRATION.as_bytes()).unwrap();
    let pk = rp
        .finish_registration(vectors::REGISTRATION_RESPONSE.as_bytes(), &pending)
        .unwrap();
    assert_eq!(b64url::encode(&pk.id), vectors::CREDENTIAL_ID);
    assert_eq!(pk.to_json(), vectors::PASSKEY);
    let pending =
        PendingAuthentication::from_json(vectors::PENDING_AUTHENTICATION.as_bytes()).unwrap();
    let res = rp
        .finish_authentication(vectors::AUTHENTICATION_RESPONSE.as_bytes(), &pending)
        .unwrap();
    assert_eq!(res.credential_id, pk.id);
    assert_eq!(res.sign_count_status, SignCount::Unused);
    assert!(res.backup_eligible && res.backup_state && !res.user_verified);
}

// §6.1.1: a counter of 0 means the authenticator keeps none (synced
// passkeys); only a stored non-zero counter that the new value does not
// exceed signals a possible clone
#[test]
fn sign_count_cases_of_6_1_1() {
    let rp = rp();
    for (stored, new, regressed, stored_after) in [
        (0, 0, false, 0),
        (0, 5, false, 5),
        (5, 5, true, 5),
        (5, 3, true, 5),
        (5, 0, true, 5),
    ] {
        let mut a = SoftAuthenticator::new(ORIGIN);
        a.counter_step = 0;
        let mut pk = enroll(&rp, &mut a, &[]).unwrap();
        pk.sign_count = stored;
        a.credentials[0].sign_count = new;
        let (options, pending) = rp.start_authentication(std::slice::from_ref(&pk)).unwrap();
        let answer = a.authenticate(&options).unwrap();
        let res = rp
            .finish_authentication(answer.as_bytes(), &pending)
            .unwrap();
        assert_eq!(res.sign_count, new, "{stored} -> {new}");
        assert_eq!(res.counter_regressed(), regressed, "{stored} -> {new}");
        let changed = pk.update(&res);
        assert_eq!(changed, stored_after != stored, "{stored} -> {new}");
        assert_eq!(pk.sign_count, stored_after, "{stored} -> {new}");
    }
}

#[test]
fn a_parallel_login_cannot_move_the_counter_back() {
    let rp = rp();
    let mut a = SoftAuthenticator::new(ORIGIN);
    let mut pk = enroll(&rp, &mut a, &[]).unwrap();
    pk.sign_count = 10;
    let (options, pending) = rp.start_authentication(std::slice::from_ref(&pk)).unwrap();
    // meanwhile another login moved the stored counter to 20
    pk.sign_count = 20;
    a.credentials[0].sign_count = 14;
    let answer = a.authenticate(&options).unwrap();
    let stale = rp
        .finish_authentication(answer.as_bytes(), &pending)
        .unwrap();
    assert_eq!((stale.sign_count, stale.counter_regressed()), (15, false));
    assert!(!pk.update(&stale));
    assert_eq!(pk.sign_count, 20);
    let current = rp
        .finish_authentication_with(answer.as_bytes(), &pending, &pk)
        .unwrap();
    assert!(current.counter_regressed());
    let mut other = pk.clone();
    other.id = vec![9; 16];
    assert_eq!(
        rp.finish_authentication_with(answer.as_bytes(), &pending, &other)
            .unwrap_err(),
        Error::UnknownCredential
    );
}

#[test]
fn user_handle_size_is_checked() {
    let rp = rp();
    assert_eq!(
        rp.start_registration(&[], "a", "A", &[]).unwrap_err(),
        Error::UserId
    );
    assert_eq!(
        rp.start_registration(&[1; 65], "a", "A", &[]).unwrap_err(),
        Error::UserId
    );
    assert!(rp.start_registration(&[1; 64], "a", "A", &[]).is_ok());
}

#[test]
fn rsa_keys_outside_2048_to_8192_bits_are_refused() {
    let key = |n: &[u8]| {
        cbor::encode(&cbor::Value::Map(vec![
            (cbor::Value::Unsigned(1), cbor::Value::Unsigned(3)),
            (cbor::Value::Unsigned(3), cbor::Value::Negative(256)),
            (cbor::Value::Negative(0), cbor::Value::Bytes(n)),
            (cbor::Value::Negative(1), cbor::Value::Bytes(&[1, 0, 1])),
        ]))
    };
    for len in [128, 255, 1025] {
        assert_eq!(
            CredentialPublicKey::from_cose(&key(&vec![0xc1; len])).unwrap_err(),
            Error::CoseKey,
            "{len}"
        );
    }
    for len in [256, 1024] {
        assert!(
            CredentialPublicKey::from_cose(&key(&vec![0xc1; len])).is_ok(),
            "{len}"
        );
    }
}

#[test]
fn client_data_with_a_byte_order_mark_is_read() {
    let mut json = b"\xEF\xBB\xBF".to_vec();
    json.extend_from_slice(br#"{"type":"t","challenge":"c","origin":"o"}"#);
    let c = webauthn_l3::client_data::CollectedClientData::parse(&json).unwrap();
    assert_eq!(c.type_, "t");
}
