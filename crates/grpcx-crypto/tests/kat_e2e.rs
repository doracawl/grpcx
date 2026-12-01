//! Known-answer tests for the primitives the end-to-end channel adds.
//!
//! - Ed25519 key pairs: RFC 8032 §7.1 TEST 1 and TEST 2.
//! - ECDSA P-256 / SHA-256 verification, fixed `r || s` and DER:
//!   RFC 6979 §A.2.5 (messages "sample" and "test").
//! - WebAuthn assertion: W3C Web Authentication Level 3, §16.2
//!   "ES256 Credential with No Attestation", the Authentication
//!   vector, with the credential key from its Registration
//!   attestation object.
//!
//! HKDF-SHA256 (RFC 5869 Appendix A) and ChaCha20-Poly1305
//! (RFC 8439 §2.8.2) are covered by `kat_hkdf` and `kat_aead`.

use grpcx_crypto::e2e::{RelyingParty, WebAuthnAssertion, WebAuthnError, verify_assertion};
use grpcx_crypto::{EcdsaP256, Ed25519, Ed25519KeyPair, SigError};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

#[test]
fn ed25519_key_pair_rfc8032_tests_1_and_2() {
    let cases = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ];
    for (seed, public, msg, sig) in cases {
        let kp = Ed25519KeyPair::from_seed(&arr(seed)).unwrap();
        assert_eq!(kp.public_key(), arr::<32>(public));
        let s = kp.sign(&hex(msg));
        assert_eq!(s, arr::<64>(sig));
        Ed25519::verify_fixed(&kp.public_key(), &hex(msg), &s).unwrap();
        let mut bad = s;
        bad[0] ^= 1;
        assert_eq!(
            Ed25519::verify_fixed(&kp.public_key(), &hex(msg), &bad),
            Err(SigError::BadSignature)
        );
    }
}

#[test]
fn ed25519_generate_round_trips_through_its_seed() {
    let a = Ed25519KeyPair::generate().unwrap();
    let b = Ed25519KeyPair::from_seed(a.seed()).unwrap();
    assert_eq!(a.public_key(), b.public_key());
    assert_ne!(
        a.public_key(),
        Ed25519KeyPair::generate().unwrap().public_key()
    );
    Ed25519::verify_fixed(&b.public_key(), b"m", &a.sign(b"m")).unwrap();
}

const P256_PUBLIC: &str = "04
    60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
    7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";

fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let int = |v: &[u8]| {
        let mut v: Vec<u8> = v.iter().copied().skip_while(|&b| b == 0).collect();
        if v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        let mut out = vec![0x02, v.len() as u8];
        out.extend(v);
        out
    };
    let (r, s) = (int(r), int(s));
    let mut out = vec![0x30, (r.len() + s.len()) as u8];
    out.extend(r);
    out.extend(s);
    out
}

#[test]
fn ecdsa_p256_rfc6979_a25_raw_and_der() {
    let public = hex(P256_PUBLIC);
    let cases = [
        (
            &b"sample"[..],
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        ),
        (
            &b"test"[..],
            "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
            "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
        ),
    ];
    for (msg, r, s) in cases {
        let (r, s) = (hex(r), hex(s));
        let raw = [r.clone(), s.clone()].concat();
        EcdsaP256::verify_raw(&public, msg, &raw).unwrap();
        let d = der(&r, &s);
        EcdsaP256::verify_der(&public, msg, &d).unwrap();
        assert_eq!(
            EcdsaP256::verify_raw(&public, b"other", &raw),
            Err(SigError::BadSignature)
        );
        assert_eq!(
            EcdsaP256::verify_der(&public, b"other", &d),
            Err(SigError::BadSignature)
        );
        // the encodings are not interchangeable
        assert!(EcdsaP256::verify_der(&public, msg, &raw).is_err());
        assert!(EcdsaP256::verify_raw(&public, msg, &d).is_err());
    }
    assert_eq!(
        EcdsaP256::verify_raw(&public[..64], b"sample", &[0; 64]),
        Err(SigError::BadKey)
    );
}

#[test]
fn ecdsa_p256_generated_key_signs_der() {
    let k = EcdsaP256::generate_pkcs8().unwrap();
    let public = EcdsaP256::public_key_of(&k).unwrap();
    let sig = EcdsaP256::sign_der(&k, b"m").unwrap();
    EcdsaP256::verify_der(&public, b"m", &sig).unwrap();
}

/// W3C WebAuthn Level 3 §16.2, Authentication.
fn w3c_vector() -> (RelyingParty, Vec<u8>, Vec<u8>, WebAuthnAssertion) {
    let rp = RelyingParty {
        rp_id: "example.org".into(),
        origins: vec!["https://example.org".into()],
    };
    // credential public key: x and y of the COSE key in the
    // registration's attestation object
    let public = hex(
        "04 afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61
            930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b9220",
    );
    let challenge = hex("39c0e7521417ba54d43e8dc95174f423dee9bf3cd804ff6d65c857c9abf4d408");
    let a = WebAuthnAssertion {
        authenticator_data: hex(
            "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b51900000000",
        ),
        client_data_json: hex(
            "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a224f63446e5568
             5158756c5455506f334a5558543049393770767a7a59425039745a63685879617630314167222c226f72
             6967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a
             66616c73657d",
        ),
        signature: hex(
            "3046022100f50a4e2e4409249c4a853ba361282f09841df4dd4547a13a87780218deffcd380221008480ac
             0f0b93538174f575bf11a1dd5d78c6e486013f937295ea13653e331e87",
        ),
    };
    (rp, public, challenge, a)
}

#[test]
fn webauthn_w3c_es256_none_assertion_verifies() {
    let (rp, public, challenge, a) = w3c_vector();
    // the vector's flags are UP | BE | BS (0x19): user verification is
    // not asserted
    assert_eq!(
        verify_assertion(&rp, &public, &challenge, &a, 0, false),
        Ok(0)
    );
    assert_eq!(
        verify_assertion(&rp, &public, &challenge, &a, 0, true),
        Err(WebAuthnError::UserVerified)
    );
}

#[test]
fn webauthn_w3c_vector_fails_each_check_when_altered() {
    let (rp, public, challenge, a) = w3c_vector();
    let check = |rp: &RelyingParty, ch: &[u8], a: &WebAuthnAssertion, stored: u32| {
        verify_assertion(rp, &public, ch, a, stored, false)
    };
    let other_rp = RelyingParty {
        rp_id: "example.com".into(),
        ..rp.clone()
    };
    assert_eq!(
        check(&other_rp, &challenge, &a, 0),
        Err(WebAuthnError::RpIdHash)
    );
    let other_origin = RelyingParty {
        origins: vec!["https://example.com".into()],
        ..rp.clone()
    };
    assert_eq!(
        check(&other_origin, &challenge, &a, 0),
        Err(WebAuthnError::Origin)
    );
    assert_eq!(check(&rp, &[0; 32], &a, 0), Err(WebAuthnError::Challenge));
    assert_eq!(check(&rp, &challenge, &a, 3), Err(WebAuthnError::SignCount));

    let mut bad = a.clone();
    let last = bad.signature.len() - 1;
    bad.signature[last] ^= 1;
    assert_eq!(
        check(&rp, &challenge, &bad, 0),
        Err(WebAuthnError::Signature)
    );
    let mut bad = a.clone();
    bad.authenticator_data[32] &= !0x01;
    assert_eq!(
        check(&rp, &challenge, &bad, 0),
        Err(WebAuthnError::UserPresent)
    );
    let mut bad = a.clone();
    bad.authenticator_data[36] = 1;
    assert_eq!(
        check(&rp, &challenge, &bad, 0),
        Err(WebAuthnError::Signature)
    );
    let mut bad = a.clone();
    bad.authenticator_data.truncate(36);
    assert_eq!(
        check(&rp, &challenge, &bad, 0),
        Err(WebAuthnError::AuthenticatorData)
    );
    // with AT and ED clear the data is exactly 37 bytes; ED set needs
    // extension bytes after them
    let mut bad = a.clone();
    bad.authenticator_data.push(0xa0);
    assert_eq!(
        check(&rp, &challenge, &bad, 0),
        Err(WebAuthnError::AuthenticatorData)
    );
    let mut bad = a.clone();
    bad.authenticator_data[32] |= 0x80;
    assert_eq!(
        check(&rp, &challenge, &bad, 0),
        Err(WebAuthnError::AuthenticatorData)
    );
    // ED set with extension bytes passes the layout check (and then
    // fails only the signature, which covered other bytes)
    bad.authenticator_data.push(0xa0);
    assert_eq!(
        check(&rp, &challenge, &bad, 0),
        Err(WebAuthnError::Signature)
    );
    let mut bad = a.clone();
    bad.client_data_json = br#"{"type":"webauthn.create","challenge":"x","origin":"y"}"#.to_vec();
    assert_eq!(check(&rp, &challenge, &bad, 0), Err(WebAuthnError::Type));
    let mut bad = a;
    bad.client_data_json.truncate(10);
    assert_eq!(
        check(&rp, &challenge, &bad, 0),
        Err(WebAuthnError::ClientData)
    );
}
