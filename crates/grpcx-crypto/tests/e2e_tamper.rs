//! Flip every bit position class of every byte of every handshake
//! message and of a record: none may produce a completed handshake or
//! an accepted record.

mod e2e_common;

use e2e_common::*;
use grpcx_crypto::e2e::{E2eError, InitiatorConfig, ProofForm, RECORD_HEADER_LEN};

/// Run the handshake built by `cfg` once untouched (to learn each
/// message's length), then once per byte of each message with that
/// byte flipped; every tampered run must fail.
fn every_byte_refused(
    name: &str,
    rcfg: &grpcx_crypto::e2e::ResponderConfig,
    table: &Table,
    cfg: &dyn Fn() -> InitiatorConfig,
    prove: &dyn Fn(&[u8; 32]) -> grpcx_crypto::e2e::DeviceProof,
) -> usize {
    let mut lens = [0usize; 3];
    let mut measure = |m: Msg, b: &mut Vec<u8>| lens[m as usize] = b.len();
    run(rcfg, table, cfg(), prove, &mut measure).unwrap();
    let mut runs = 0;
    for (which, len) in [Msg::One, Msg::Two, Msg::Three].into_iter().zip(lens) {
        for pos in 0..len {
            for mask in [0x01u8, 0x80] {
                let mut flip = |m: Msg, b: &mut Vec<u8>| {
                    if m == which {
                        // DER signatures vary in length between runs
                        let p = pos.min(b.len() - 1);
                        b[p] ^= mask;
                    }
                };
                let got = run(rcfg, table, cfg(), prove, &mut flip);
                assert!(
                    got.is_err(),
                    "{name}: {which:?} byte {pos} mask {mask:#x} accepted"
                );
                runs += 1;
            }
        }
        // truncation and extension are refused too
        let mut cut = |m: Msg, b: &mut Vec<u8>| {
            if m == which {
                b.pop();
            }
        };
        assert!(
            run(rcfg, table, cfg(), prove, &mut cut).is_err(),
            "{name}: {which:?} cut"
        );
        let mut grow = |m: Msg, b: &mut Vec<u8>| {
            if m == which {
                b.push(0);
            }
        };
        assert!(
            run(rcfg, table, cfg(), prove, &mut grow).is_err(),
            "{name}: {which:?} grown"
        );
        runs += 2;
    }
    runs
}

#[test]
fn tampered_full_handshakes_never_complete() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"phone", dev.public, ProofForm::Signature);
    let id = identity_of(&rcfg);
    let n = every_byte_refused("full", &rcfg, &table, &|| full(b"phone", id), &|c| {
        dev.der(c)
    });
    assert!(n > 600, "{n}");
}

#[test]
fn tampered_webauthn_handshakes_never_complete() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"web", dev.public, ProofForm::WebAuthn { sign_count: 0 });
    let id = identity_of(&rcfg);
    let prove = |c: &[u8; 32]| dev.webauthn(c, 0, 0x05);
    every_byte_refused("webauthn", &rcfg, &table, &|| full(b"web", id), &prove);
}

#[test]
fn tampered_pairing_and_resume_handshakes_never_complete() {
    let pk = [0x33; 32];
    let rcfg = responder_config(Some(pk));
    let table = Table::default();
    let dev = DeviceSigner::new();
    let id = identity_of(&rcfg);
    let prove = |c: &[u8; 32]| dev.raw(c);
    every_byte_refused(
        "pair",
        &rcfg,
        &table,
        &|| pair(b"new", dev.public, pk, id),
        &prove,
    );

    table.add_device(b"new", dev.public, ProofForm::Signature);
    let (i, r) = run(&rcfg, &table, full(b"new", id), &prove, &mut no_tamper).unwrap();
    table.keep_launch(&r.launch);
    every_byte_refused("resume", &rcfg, &table, &|| resume(&i.launch, id), &prove);
}

#[test]
fn tampered_replayed_and_reordered_records_are_refused() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let id = identity_of(&rcfg);
    let (i, r) = run(
        &rcfg,
        &table,
        full(b"d", id),
        &|c| dev.raw(c),
        &mut no_tamper,
    )
    .unwrap();
    let mut sealer = i.session.sealer(5);
    let mut good = Vec::new();
    sealer.seal(b"payload bytes", &mut good).unwrap();

    for pos in 0..good.len() {
        for mask in [0x01u8, 0x80] {
            let mut opener = r.session.opener(5);
            let mut bad = good.clone();
            bad[pos] ^= mask;
            let got = opener.open(&mut bad);
            assert!(
                matches!(got, Err(E2eError::BadRecord | E2eError::Replay)),
                "byte {pos} mask {mask:#x}: {got:?}"
            );
        }
    }
    let mut opener = r.session.opener(5);
    assert!(
        opener
            .open(&mut good[..RECORD_HEADER_LEN + 15].to_vec())
            .is_err()
    );
    assert_eq!(opener.open(&mut good.clone()).unwrap(), b"payload bytes");
    // replay
    assert_eq!(opener.open(&mut good.clone()), Err(E2eError::Replay));
    // reorder: the second record arrives before the first
    let (mut a, mut b) = (Vec::new(), Vec::new());
    sealer.seal(b"second", &mut a).unwrap();
    sealer.seal(b"third", &mut b).unwrap();
    assert_eq!(opener.open(&mut b).unwrap(), b"third");
    assert_eq!(opener.open(&mut a), Err(E2eError::Replay));
    // a record of another stream or the other direction
    let mut other = Vec::new();
    i.session.sealer(6).seal(b"x", &mut other).unwrap();
    assert_eq!(
        r.session.opener(5).open(&mut other),
        Err(E2eError::BadRecord)
    );
    let mut back = Vec::new();
    r.session.sealer(5).seal(b"x", &mut back).unwrap();
    assert_eq!(
        r.session.opener(5).open(&mut back),
        Err(E2eError::BadRecord)
    );
}
