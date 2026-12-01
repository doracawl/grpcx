//! Handshake round trips of every kind and the refusals that do not
//! need byte-level tampering.

mod e2e_common;

use e2e_common::*;
use grpcx_crypto::e2e::{
    E2eError, Initiator, InitiatorConfig, InitiatorMode, ProofForm, Responder, Verified,
    VersionRange, WebAuthnError,
};

#[test]
fn full_handshake_with_raw_and_der_signatures() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"phone", dev.public, ProofForm::Signature);
    for der in [false, true] {
        let prove = |c: &[u8; 32]| if der { dev.der(c) } else { dev.raw(c) };
        let (mut i, mut r) = run(
            &rcfg,
            &table,
            full(b"phone", identity_of(&rcfg)),
            &prove,
            &mut no_tamper,
        )
        .unwrap();
        assert_eq!(
            r.verified,
            Verified::Device {
                device_id: b"phone".to_vec(),
                sign_count: None
            }
        );
        assert_eq!(i.session.version(), 1);
        assert_eq!(i.launch.resume_id, r.launch.resume_id);
        assert_eq!(i.launch.key.expose(), r.launch.key.expose());
        exchange(&mut i, &mut r);
    }
}

#[test]
fn pairing_then_full_then_resume() {
    let pk = [0x5a; 32];
    let rcfg = responder_config(Some(pk));
    let table = Table::default();
    let dev = DeviceSigner::new();
    let id = identity_of(&rcfg);
    let prove = |c: &[u8; 32]| dev.der(c);

    let (mut i, mut r) = run(
        &rcfg,
        &table,
        pair(b"tablet", dev.public, pk, id),
        &prove,
        &mut no_tamper,
    )
    .unwrap();
    let Verified::Paired { device_id, key } = r.verified.clone() else {
        panic!("{:?}", r.verified)
    };
    assert_eq!(device_id, b"tablet");
    assert_eq!(key.public_key, dev.public);
    assert_eq!(i.session.confirmation_code(), r.session.confirmation_code());
    assert!(i.session.confirmation_code() < 1_000_000);
    exchange(&mut i, &mut r);
    table.add_device(&device_id, key.public_key, key.form);

    let (mut i, mut r) = run(&rcfg, &table, full(b"tablet", id), &prove, &mut no_tamper).unwrap();
    table.keep_launch(&r.launch);
    exchange(&mut i, &mut r);

    let never = |_: &[u8; 32]| -> grpcx_crypto::e2e::DeviceProof { panic!("resume must not sign") };
    let (mut i2, mut r2) =
        run(&rcfg, &table, resume(&i.launch, id), &never, &mut no_tamper).unwrap();
    assert_eq!(
        r2.verified,
        Verified::Resumed {
            device_id: b"tablet".to_vec()
        }
    );
    assert_eq!(i2.launch.resume_id, i.launch.resume_id);
    exchange(&mut i2, &mut r2);
    // a resume derives fresh traffic keys
    let mut rec = Vec::new();
    i.session.sealer(7).unwrap().seal(b"old", &mut rec).unwrap();
    assert_eq!(
        r2.session.opener(7).unwrap().open(&mut rec),
        Err(E2eError::BadRecord)
    );
}

#[test]
fn webauthn_device_full_handshake_and_its_checks() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    let id = identity_of(&rcfg);
    table.add_device(
        b"browser",
        dev.public,
        ProofForm::WebAuthn { sign_count: 4 },
    );

    let ok = |c: &[u8; 32]| dev.webauthn(c, 5, 0x05);
    let (mut i, mut r) = run(&rcfg, &table, full(b"browser", id), &ok, &mut no_tamper).unwrap();
    assert_eq!(
        r.verified,
        Verified::Device {
            device_id: b"browser".to_vec(),
            sign_count: Some(5)
        }
    );
    exchange(&mut i, &mut r);

    let cases: [(u32, u8, E2eError); 3] = [
        (4, 0x05, E2eError::WebAuthn(WebAuthnError::SignCount)),
        (9, 0x01, E2eError::WebAuthn(WebAuthnError::UserVerified)),
        (9, 0x04, E2eError::WebAuthn(WebAuthnError::UserPresent)),
    ];
    for (count, flags, want) in cases {
        let p = |c: &[u8; 32]| dev.webauthn(c, count, flags);
        let got = run(&rcfg, &table, full(b"browser", id), &p, &mut no_tamper).err();
        assert_eq!(got, Some(want));
    }
    // a signature-form proof from a WebAuthn device is refused
    let raw = |c: &[u8; 32]| dev.raw(c);
    let got = run(&rcfg, &table, full(b"browser", id), &raw, &mut no_tamper).err();
    assert_eq!(got, Some(E2eError::Mode));
}

#[test]
fn identity_device_and_launch_refusals() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    let other = DeviceSigner::new();
    let id = identity_of(&rcfg);
    table.add_device(b"phone", dev.public, ProofForm::Signature);
    let prove = |c: &[u8; 32]| dev.raw(c);

    let wrong_id = run(
        &rcfg,
        &table,
        full(b"phone", [9; 32]),
        &prove,
        &mut no_tamper,
    )
    .err();
    assert_eq!(wrong_id, Some(E2eError::WrongIdentity));
    let unknown = run(&rcfg, &table, full(b"laptop", id), &prove, &mut no_tamper).err();
    assert_eq!(unknown, Some(E2eError::UnknownDevice));
    let wrong_key = |c: &[u8; 32]| other.raw(c);
    let bad = run(
        &rcfg,
        &table,
        full(b"phone", id),
        &wrong_key,
        &mut no_tamper,
    )
    .err();
    assert_eq!(bad, Some(E2eError::BadSignature));

    // a launch the responder no longer keeps (revoked) cannot resume
    let (i, r) = run(&rcfg, &table, full(b"phone", id), &prove, &mut no_tamper).unwrap();
    drop(r);
    let gone = run(&rcfg, &table, resume(&i.launch, id), &prove, &mut no_tamper).err();
    assert_eq!(gone, Some(E2eError::UnknownLaunch));
    // a forged launch key fails the resume MAC
    let (i, r) = run(&rcfg, &table, full(b"phone", id), &prove, &mut no_tamper).unwrap();
    table.keep_launch(&r.launch);
    let mut forged = i.launch.copy();
    forged.key = grpcx_crypto::e2e::Secret32::from_bytes([1; 32]);
    let got = run(&rcfg, &table, resume(&forged, id), &prove, &mut no_tamper).err();
    assert_eq!(got, Some(E2eError::BadMac));
}

#[test]
fn pairing_refusals() {
    let dev = DeviceSigner::new();
    let table = Table::default();
    let prove = |c: &[u8; 32]| dev.raw(c);
    let closed = responder_config(None);
    let id = identity_of(&closed);
    let got = run(
        &closed,
        &table,
        pair(b"t", dev.public, [1; 32], id),
        &prove,
        &mut no_tamper,
    );
    assert_eq!(got.err(), Some(E2eError::Mode));

    let open = responder_config(Some([1; 32]));
    let wrong = run(
        &open,
        &table,
        pair(b"t", dev.public, [2; 32], id),
        &prove,
        &mut no_tamper,
    );
    assert_eq!(wrong.err(), Some(E2eError::Decrypt));
    // the proof must be made by the key the device asks to record
    let other = DeviceSigner::new();
    let p = |c: &[u8; 32]| other.raw(c);
    let got = run(
        &open,
        &table,
        pair(b"t", dev.public, [1; 32], id),
        &p,
        &mut no_tamper,
    );
    assert_eq!(got.err(), Some(E2eError::BadSignature));
    // failed attempts leave the offer open
    assert!(!open.pairing.as_ref().unwrap().is_used());

    // an id already in the device table is not replaced
    table.add_device(b"t", other.public, ProofForm::Signature);
    let got = run(
        &open,
        &table,
        pair(b"t", dev.public, [1; 32], id),
        &prove,
        &mut no_tamper,
    );
    assert_eq!(got.err(), Some(E2eError::DeviceExists));

    // the offer pairs one device; a handshake already past message 2
    // when it closes is refused too
    let (late_init, late_m1) =
        grpcx_crypto::e2e::Initiator::start(pair(b"u2", dev.public, [1; 32], id)).unwrap();
    let (late_resp, late_m2) = grpcx_crypto::e2e::Responder::accept(&open, &late_m1).unwrap();
    run(
        &open,
        &table,
        pair(b"u1", dev.public, [1; 32], id),
        &prove,
        &mut no_tamper,
    )
    .unwrap();
    assert!(open.pairing.as_ref().unwrap().is_used());
    let grpcx_crypto::e2e::AfterHello::NeedProof(req) = late_init.on_hello(&late_m2).unwrap()
    else {
        panic!("pairing needs a proof")
    };
    let proof = prove(req.challenge());
    let late = req.finish(proof).unwrap();
    assert_eq!(
        late_resp.finish(&open, &table, &late.msg3).err(),
        Some(E2eError::Mode)
    );
    let again = run(
        &open,
        &table,
        pair(b"u3", dev.public, [1; 32], id),
        &prove,
        &mut no_tamper,
    );
    assert_eq!(again.err(), Some(E2eError::Mode));
}

fn versions(i: VersionRange, r: VersionRange) -> Result<u16, E2eError> {
    let mut rcfg = responder_config(None);
    rcfg.versions = r;
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let mut icfg = full(b"d", identity_of(&rcfg));
    icfg.versions = i;
    let prove = |c: &[u8; 32]| dev.raw(c);
    let (a, b) = run(&rcfg, &table, icfg, &prove, &mut no_tamper)?;
    assert_eq!(a.session.version(), b.session.version());
    Ok(a.session.version())
}

#[test]
fn version_negotiation_and_downgrade() {
    let r = |min, cur| VersionRange { min, cur };
    assert_eq!(versions(r(1, 2), r(2, 5)), Ok(2));
    assert_eq!(versions(r(1, 7), r(1, 3)), Ok(3));
    assert_eq!(versions(r(1, 1), r(2, 3)), Err(E2eError::Version));
    assert_eq!(versions(r(3, 2), r(1, 3)), Err(E2eError::Version));

    // a relay rewriting the initiator's range in message 1 to [1, 1]
    let rcfg = {
        let mut c = responder_config(None);
        c.versions = r(1, 3);
        c
    };
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let prove = |c: &[u8; 32]| dev.raw(c);
    let icfg = || InitiatorConfig {
        responder_identity: identity_of(&rcfg),
        versions: r(1, 3),
        mode: InitiatorMode::Full {
            device_id: b"d".to_vec(),
        },
    };
    let mut down1 = |m: Msg, b: &mut Vec<u8>| {
        if m == Msg::One {
            b[3..5].copy_from_slice(&1u16.to_be_bytes());
        }
    };
    assert_eq!(
        run(&rcfg, &table, icfg(), &prove, &mut down1).err(),
        Some(E2eError::Version)
    );
    // and also the responder's range and choice in message 2
    let mut down2 = |m: Msg, b: &mut Vec<u8>| match m {
        Msg::One => b[3..5].copy_from_slice(&1u16.to_be_bytes()),
        Msg::Two => b[5..7].copy_from_slice(&1u16.to_be_bytes()),
        Msg::Three => {}
    };
    assert_eq!(
        run(&rcfg, &table, icfg(), &prove, &mut down2).err(),
        Some(E2eError::Decrypt)
    );
}

#[test]
fn a_message_3_replayed_into_another_handshake_is_refused() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    let id = identity_of(&rcfg);
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let prove = |c: &[u8; 32]| dev.raw(c);
    let (i, _) = run(&rcfg, &table, full(b"d", id), &prove, &mut no_tamper).unwrap();
    let (_, m1) = Initiator::start(full(b"d", id)).unwrap();
    let (resp, _) = Responder::accept(&rcfg, &m1).unwrap();
    assert_eq!(
        resp.finish(&rcfg, &table, &i.msg3).err(),
        Some(E2eError::Decrypt)
    );
    // and a replayed message 1 yields a handshake nobody can finish
    let (init, m1) = Initiator::start(full(b"d", id)).unwrap();
    let (_, m2a) = Responder::accept(&rcfg, &m1).unwrap();
    let (_, m2b) = Responder::accept(&rcfg, &m1).unwrap();
    assert_ne!(m2a, m2b);
    assert!(init.on_hello(&m2a).is_ok());
}

#[test]
fn device_ids_outside_1_to_64_bytes_are_refused() {
    let rcfg = responder_config(None);
    let id = identity_of(&rcfg);
    for bad in [&b""[..], &[7u8; 65]] {
        let (init, m1) = Initiator::start(full(bad, id)).unwrap();
        let (_, m2) = Responder::accept(&rcfg, &m1).unwrap();
        assert_eq!(init.on_hello(&m2).err(), Some(E2eError::Malformed));
    }
}
