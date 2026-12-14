//! One counterexample per registration rule (WebAuthn §7.1), built from
//! a software authenticator's answer with one part changed.

use webauthn_l3::cbor::{self, CborError, Value};
use webauthn_l3::soft::SoftAuthenticator;
use webauthn_l3::{
    AttestationType, CoseAlgorithm, Error, RegistrationExpectation, RegistrationResponse,
    verify_registration,
};

const RP: &str = "login.example.com";
const ORIGIN: &str = "https://login.example.com";
const CHALLENGE: [u8; 32] = [7; 32];

fn options(algs: &str) -> String {
    format!(
        r#"{{"rp":{{"id":"{RP}","name":"x"}},"user":{{"id":"dXNlcg","name":"u","displayName":"U"}},"challenge":"{}","pubKeyCredParams":[{algs}]}}"#,
        webauthn_l3::b64url::encode(&CHALLENGE)
    )
}

fn fresh(auth: &mut SoftAuthenticator) -> RegistrationResponse {
    let json = auth
        .register(&options(r#"{"type":"public-key","alg":-7}"#))
        .unwrap();
    RegistrationResponse::from_json(json.as_bytes()).unwrap()
}

struct Exp {
    rp_id: &'static str,
    origins: Vec<String>,
    tops: Vec<String>,
    challenge: Vec<u8>,
    uv: bool,
    algs: Vec<CoseAlgorithm>,
}

impl Exp {
    fn new() -> Self {
        Exp {
            rp_id: RP,
            origins: vec![ORIGIN.into()],
            tops: vec![],
            challenge: CHALLENGE.to_vec(),
            uv: true,
            algs: vec![CoseAlgorithm::Es256],
        }
    }
    fn run(&self, r: &RegistrationResponse) -> Result<webauthn_l3::RegisteredCredential, Error> {
        verify_registration(
            &RegistrationExpectation {
                rp_id: self.rp_id,
                origins: &self.origins,
                top_origins: &self.tops,
                challenge: &self.challenge,
                user_verification_required: self.uv,
                user_presence_required: true,
                algorithms: &self.algs,
            },
            r,
        )
    }
}

// rebuild the attestation object of `r` after `f` changes its parts
fn with_parts(
    r: &RegistrationResponse,
    f: impl FnOnce(&mut String, &mut Vec<(Value<'static>, Value<'static>)>, &mut Vec<u8>),
) -> RegistrationResponse {
    let v = cbor::decode(&r.attestation_object).unwrap();
    let mut fmt = v.get_text("fmt").unwrap().as_text().unwrap().to_string();
    let mut auth_data = v.get_text("authData").unwrap().as_bytes().unwrap().to_vec();
    let mut stmt: Vec<(Value<'static>, Value<'static>)> = v
        .get_text("attStmt")
        .unwrap()
        .as_map()
        .unwrap()
        .iter()
        .map(|(k, x)| (leak(k), leak(x)))
        .collect();
    f(&mut fmt, &mut stmt, &mut auth_data);
    let fmt: &'static str = Box::leak(fmt.into_boxed_str());
    let auth_data: &'static [u8] = Box::leak(auth_data.into_boxed_slice());
    let att = cbor::encode(&Value::Map(vec![
        (Value::Text("fmt"), Value::Text(fmt)),
        (Value::Text("attStmt"), Value::Map(stmt)),
        (Value::Text("authData"), Value::Bytes(auth_data)),
    ]));
    RegistrationResponse {
        attestation_object: att,
        ..r.clone()
    }
}

fn leak(v: &Value<'_>) -> Value<'static> {
    let bytes: &'static [u8] = Box::leak(cbor::encode(v).into_boxed_slice());
    cbor::decode(bytes).unwrap()
}

// offset of the COSE key inside authenticator data
fn cose_at(auth_data: &[u8]) -> usize {
    let id_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    55 + id_len
}

fn replace_cose(
    auth_data: &mut Vec<u8>,
    f: impl FnOnce(&mut Vec<(Value<'static>, Value<'static>)>),
) {
    let at = cose_at(auth_data);
    let key = leak(&cbor::decode(&auth_data[at..]).unwrap());
    let Value::Map(mut m) = key else { panic!() };
    f(&mut m);
    auth_data.truncate(at);
    auth_data.extend_from_slice(&cbor::encode(&Value::Map(m)));
}

#[test]
fn a_fresh_registration_passes() {
    let mut a = SoftAuthenticator::new(ORIGIN);
    let r = fresh(&mut a);
    let c = Exp::new().run(&r).unwrap();
    assert_eq!(c.attestation, AttestationType::None);
    assert_eq!(c.sign_count, 1);
    assert_eq!(c.transports, vec!["internal".to_string()]);
    a.self_attestation = true;
    let c = Exp::new().run(&fresh(&mut a)).unwrap();
    assert_eq!(c.attestation, AttestationType::SelfAttestation);
}

#[test]
fn client_data_rules() {
    let r = fresh(&mut SoftAuthenticator::new(ORIGIN));
    let mut e = Exp::new();
    e.challenge = vec![8; 32];
    assert_eq!(e.run(&r).unwrap_err(), Error::Challenge);
    let mut e = Exp::new();
    e.challenge = vec![7; 15];
    assert_eq!(e.run(&r).unwrap_err(), Error::ChallengeTooShort);
    let mut e = Exp::new();
    e.origins = vec!["https://evil.example.com".into()];
    assert_eq!(e.run(&r).unwrap_err(), Error::Origin);
    // an origin differing only by a trailing slash or scheme is refused
    for o in ["https://login.example.com/", "http://login.example.com"] {
        let mut e = Exp::new();
        e.origins = vec![o.into()];
        assert_eq!(e.run(&r).unwrap_err(), Error::Origin, "{o}");
    }

    let cd = |json: &str| RegistrationResponse {
        client_data_json: json.as_bytes().to_vec(),
        ..r.clone()
    };
    let ch = webauthn_l3::b64url::encode(&CHALLENGE);
    let typed = format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"{ORIGIN}"}}"#);
    assert_eq!(
        Exp::new().run(&cd(&typed)).unwrap_err(),
        Error::ClientDataType
    );
    let cross = format!(
        r#"{{"type":"webauthn.create","challenge":"{ch}","origin":"{ORIGIN}","crossOrigin":true,"topOrigin":"https://top.example"}}"#
    );
    assert_eq!(Exp::new().run(&cd(&cross)).unwrap_err(), Error::TopOrigin);
    let mut e = Exp::new();
    e.tops = vec!["https://top.example".into()];
    // passes the client data checks, then fails the signature-free
    // checks only because nothing else changed: it registers
    assert!(e.run(&cd(&cross)).is_ok());
    let top_only = format!(
        r#"{{"type":"webauthn.create","challenge":"{ch}","origin":"{ORIGIN}","topOrigin":"https://top.example"}}"#
    );
    assert_eq!(e.run(&cd(&top_only)).unwrap_err(), Error::TopOrigin);
    for bad in [
        String::from("{"),
        format!(r#"{{"type":"webauthn.create","origin":"{ORIGIN}"}}"#),
        format!(
            r#"{{"type":"webauthn.create","challenge":"{ch}","origin":"{ORIGIN}","crossOrigin":"no"}}"#
        ),
        format!(
            r#"{{"type":"webauthn.create","challenge":"{ch}","origin":"{ORIGIN}","type":"x"}}"#
        ),
    ] {
        assert_eq!(
            Exp::new().run(&cd(&bad)).unwrap_err(),
            Error::ClientDataJson,
            "{bad}"
        );
    }
}

#[test]
fn authenticator_data_rules() {
    let mut a = SoftAuthenticator::new(ORIGIN);
    let r = fresh(&mut a);
    let mut e = Exp::new();
    e.rp_id = "example.com";
    assert_eq!(e.run(&r).unwrap_err(), Error::RpIdHash);

    let flip = |mask_off: u8, mask_on: u8| {
        with_parts(&r, |_, _, ad| ad[32] = (ad[32] & !mask_off) | mask_on)
    };
    assert_eq!(
        Exp::new().run(&flip(0x01, 0)).unwrap_err(),
        Error::UserPresent
    );
    assert_eq!(
        Exp::new().run(&flip(0x04, 0)).unwrap_err(),
        Error::UserVerified
    );
    let mut e = Exp::new();
    e.uv = false;
    assert!(e.run(&flip(0x04, 0)).is_ok());
    assert_eq!(
        Exp::new().run(&flip(0, 0x10)).unwrap_err(),
        Error::BackupState
    );
    assert!(Exp::new().run(&flip(0, 0x18)).is_ok());
    assert_eq!(
        Exp::new().run(&flip(0x40, 0)).unwrap_err(),
        Error::AuthenticatorData,
        "AT clear with credential data following"
    );
    assert_eq!(
        Exp::new()
            .run(&with_parts(&r, |_, _, ad| {
                ad[32] &= !0x40;
                ad.truncate(37);
            }))
            .unwrap_err(),
        Error::MissingAttestedCredentialData
    );
    assert_eq!(
        Exp::new().run(&flip(0, 0x80)).unwrap_err(),
        Error::AuthenticatorData,
        "ED set without extensions"
    );
    let with_ext = with_parts(&r, |_, _, ad| {
        ad[32] |= 0x80;
        ad.extend_from_slice(&[0xa1, 0x61, b'x', 0xf5]);
    });
    assert_eq!(
        Exp::new().run(&with_ext).unwrap().extensions,
        Some(vec![0xa1, 0x61, b'x', 0xf5])
    );
    for tail in [&[0xa0, 0x00][..], &[0x80], &[0xa1, 0x61]] {
        let bad = with_parts(&r, |_, _, ad| {
            ad[32] |= 0x80;
            ad.extend_from_slice(tail);
        });
        assert_eq!(
            Exp::new().run(&bad).unwrap_err(),
            Error::AuthenticatorData,
            "{tail:?}"
        );
    }
    let trailing = with_parts(&r, |_, _, ad| ad.push(0));
    assert_eq!(
        Exp::new().run(&trailing).unwrap_err(),
        Error::AuthenticatorData
    );
    for n in [36, 40, 54, 60] {
        let short = with_parts(&r, |_, _, ad| ad.truncate(n));
        assert!(
            matches!(
                Exp::new().run(&short).unwrap_err(),
                Error::AuthenticatorData | Error::Cbor(_)
            ),
            "{n}"
        );
    }
}

#[test]
fn credential_id_rules() {
    let r = fresh(&mut SoftAuthenticator::new(ORIGIN));
    let resize = |n: usize| {
        with_parts(&r, |_, _, ad| {
            let at = cose_at(ad);
            let key = ad[at..].to_vec();
            ad.truncate(53);
            ad.extend_from_slice(&(n as u16).to_be_bytes());
            ad.extend(std::iter::repeat_n(0x5a, n));
            ad.extend_from_slice(&key);
        })
    };
    let long = RegistrationResponse {
        raw_id: vec![0x5a; 1024],
        ..resize(1024)
    };
    assert_eq!(
        Exp::new().run(&long).unwrap_err(),
        Error::CredentialIdTooLong
    );
    let max = RegistrationResponse {
        raw_id: vec![0x5a; 1023],
        ..resize(1023)
    };
    assert_eq!(Exp::new().run(&max).unwrap().id.len(), 1023);
    assert_eq!(
        Exp::new().run(&resize(0)).unwrap_err(),
        Error::AuthenticatorData,
        "empty credential ID"
    );
    let other = RegistrationResponse {
        raw_id: vec![1; 32],
        ..r.clone()
    };
    assert_eq!(
        Exp::new().run(&other).unwrap_err(),
        Error::CredentialIdMismatch
    );
}

#[test]
fn cbor_rules() {
    let r = fresh(&mut SoftAuthenticator::new(ORIGIN));
    let mut long = r.clone();
    long.attestation_object.push(0x00);
    assert_eq!(
        Exp::new().run(&long).unwrap_err(),
        Error::Cbor(CborError::TrailingBytes)
    );
    for n in [0, 1, 10, r.attestation_object.len() - 1] {
        let mut short = r.clone();
        short.attestation_object.truncate(n);
        assert_eq!(
            Exp::new().run(&short).unwrap_err(),
            Error::Cbor(CborError::Truncated),
            "{n}"
        );
    }
    let not_bytes = cbor::encode(&Value::Map(vec![
        (Value::Text("fmt"), Value::Text("none")),
        (Value::Text("attStmt"), Value::Map(vec![])),
        (Value::Text("authData"), Value::Text("x")),
    ]));
    let r2 = RegistrationResponse {
        attestation_object: not_bytes,
        ..r.clone()
    };
    assert_eq!(Exp::new().run(&r2).unwrap_err(), Error::AttestationObject);
}

#[test]
fn cose_key_rules() {
    let r = fresh(&mut SoftAuthenticator::new(ORIGIN));
    let key = |f: fn(&mut Vec<(Value<'static>, Value<'static>)>)| {
        Exp::new().run(&with_parts(&r, |_, _, ad| replace_cose(ad, f)))
    };
    fn set(m: &mut [(Value<'static>, Value<'static>)], label: i64, v: Value<'static>) {
        let k = m
            .iter_mut()
            .find(|(k, _)| k.as_i64() == Some(label))
            .unwrap();
        k.1 = v;
    }
    // P-256 key labelled ES384, and ES256 on curve P-384
    assert_eq!(
        key(|m| set(m, 3, Value::Negative(34))).unwrap_err(),
        Error::CoseKeyMismatch
    );
    assert_eq!(
        key(|m| set(m, -1, Value::Unsigned(2))).unwrap_err(),
        Error::CoseKeyMismatch
    );
    // EdDSA on an EC2 key, RS256 on an EC2 key
    assert_eq!(
        key(|m| set(m, 3, Value::Negative(7))).unwrap_err(),
        Error::CoseKeyMismatch
    );
    assert_eq!(
        key(|m| set(m, 3, Value::Negative(256))).unwrap_err(),
        Error::CoseKeyMismatch
    );
    // OKP key type with EC2 parameters
    assert_eq!(
        key(|m| set(m, 1, Value::Unsigned(1))).unwrap_err(),
        Error::CoseKeyMismatch
    );
    assert_eq!(
        key(|m| set(m, 3, Value::Negative(999))).unwrap_err(),
        Error::UnsupportedAlgorithm(-1000)
    );
    assert_eq!(
        key(|m| set(m, -2, Value::Bytes(&[1; 31]))).unwrap_err(),
        Error::CoseKey
    );
    assert_eq!(
        key(|m| set(m, -3, Value::Bool(true))).unwrap_err(),
        Error::CoseKey
    );
    assert_eq!(
        key(|m| set(m, 1, Value::Unsigned(9))).unwrap_err(),
        Error::CoseKey
    );
    assert_eq!(
        key(|m| m.retain(|(k, _)| k.as_i64() != Some(3))).unwrap_err(),
        Error::CoseKey
    );
    assert_eq!(
        key(|m| m.push((Value::Negative(3), Value::Bytes(&[1; 32])))).unwrap_err(),
        Error::CoseKey,
        "private key present"
    );
    // the key is not checked against the curve until it verifies a
    // signature; `none` attestation verifies none, so a key off the
    // curve registers and every later assertion fails
    assert!(key(|m| set(m, -3, Value::Bytes(&[0; 32]))).is_ok());
}

#[test]
fn algorithm_must_be_offered() {
    let r = fresh(&mut SoftAuthenticator::new(ORIGIN));
    let mut e = Exp::new();
    e.algs = vec![CoseAlgorithm::Rs256, CoseAlgorithm::EdDsa];
    assert_eq!(e.run(&r).unwrap_err(), Error::AlgorithmNotAllowed(-7));
}

#[test]
fn attestation_statement_rules() {
    let mut a = SoftAuthenticator::new(ORIGIN);
    a.self_attestation = true;
    let packed = fresh(&mut a);
    let none = fresh(&mut SoftAuthenticator::new(ORIGIN));
    let run = |r: &RegistrationResponse| Exp::new().run(r).unwrap_err();

    assert_eq!(
        run(&with_parts(&none, |_, s, _| s
            .push((Value::Text("alg"), Value::Negative(6))))),
        Error::AttestationStatement,
        "none with a statement"
    );
    assert_eq!(
        run(&with_parts(&none, |f, _, _| *f = "packed".into())),
        Error::AttestationStatement,
        "packed without alg and sig"
    );
    for fmt in [
        "tpm",
        "android-key",
        "android-safetynet",
        "apple",
        "fido-u2f",
        "compound",
        "None",
        "x",
    ] {
        assert_eq!(
            run(&with_parts(&none, |f, _, _| *f = fmt.into())),
            Error::UnsupportedAttestation(fmt.into())
        );
    }
    assert_eq!(
        run(&with_parts(&packed, |_, s, _| s
            .push((Value::Text("x5c"), Value::Array(vec![]))))),
        Error::UnsupportedAttestation("packed with x5c".into())
    );
    assert_eq!(
        run(&with_parts(&packed, |_, s, _| s
            .push((Value::Text("extra"), Value::Null)))),
        Error::AttestationStatement
    );
    assert_eq!(
        run(&with_parts(&packed, |_, s, _| s[0].1 = Value::Negative(256))),
        Error::AttestationAlgorithmMismatch
    );
    assert_eq!(
        run(&with_parts(&packed, |_, s, _| {
            let Value::Bytes(b) = s[1].1 else { panic!() };
            let mut b = b.to_vec();
            let last = b.len() - 1;
            b[last] ^= 1;
            s[1].1 = Value::Bytes(Box::leak(b.into_boxed_slice()));
        })),
        Error::Signature
    );
    // self attestation covers the authenticator data: changing the
    // counter breaks it
    assert_eq!(
        run(&with_parts(&packed, |_, _, ad| ad[36] ^= 1)),
        Error::Signature
    );
}
