//! Flip every bit position class of every byte of every handshake
//! message and of a record: none may produce a completed handshake or
//! an accepted record.

mod e2e_common;

use e2e_common::*;
use grpcx_crypto::e2e::{
    E2eError, InitiatorConfig, InitiatorDone, MAX_RECORD_AGE, ProofForm, RECORD_HEADER_LEN,
    RECORD_OVERHEAD, RECORDS_PER_KEY, RecordOpener, RecordSealer, ResponderConfig, ResponderDone,
};
use std::time::Instant;

/// Run the handshake built by `cfg` once untouched (to learn each
/// message's length), then once per byte of each message with that
/// byte flipped; every tampered run must fail. Each run gets a fresh
/// responder config, so a pairing offer closed by the untouched run
/// does not decide the outcome.
fn every_byte_refused(
    name: &str,
    rcfg: &dyn Fn() -> ResponderConfig,
    table: &Table,
    cfg: &dyn Fn() -> InitiatorConfig,
    prove: &dyn Fn(&[u8; 32]) -> grpcx_crypto::e2e::DeviceProof,
) -> usize {
    let mut lens = [0usize; 3];
    let mut measure = |m: Msg, b: &mut Vec<u8>| lens[m as usize] = b.len();
    run(&rcfg(), table, cfg(), prove, &mut measure).unwrap();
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
                let got = run(&rcfg(), table, cfg(), prove, &mut flip);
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
            run(&rcfg(), table, cfg(), prove, &mut cut).is_err(),
            "{name}: {which:?} cut"
        );
        let mut grow = |m: Msg, b: &mut Vec<u8>| {
            if m == which {
                b.push(0);
            }
        };
        assert!(
            run(&rcfg(), table, cfg(), prove, &mut grow).is_err(),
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
    let fresh = || responder_config(None);
    let n = every_byte_refused("full", &fresh, &table, &|| full(b"phone", id), &|c| {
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
    let fresh = || responder_config(None);
    every_byte_refused("webauthn", &fresh, &table, &|| full(b"web", id), &prove);
}

#[test]
fn tampered_pairing_and_resume_handshakes_never_complete() {
    let pk = [0x33; 32];
    let rcfg = responder_config(Some(pk));
    let table = Table::default();
    let dev = DeviceSigner::new();
    let id = identity_of(&rcfg);
    let prove = |c: &[u8; 32]| dev.raw(c);
    let fresh = || responder_config(Some(pk));
    every_byte_refused(
        "pair",
        &fresh,
        &table,
        &|| pair(b"new", dev.public, pk, id),
        &prove,
    );

    table.add_device(b"new", dev.public, ProofForm::Signature);
    let (i, r) = run(&rcfg, &table, full(b"new", id), &prove, &mut no_tamper).unwrap();
    table.keep_launch(&r.launch);
    every_byte_refused("resume", &fresh, &table, &|| resume(&i.launch, id), &prove);
}

/// A completed full handshake for the record tests.
fn session() -> (InitiatorDone, ResponderDone) {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let id = identity_of(&rcfg);
    run(
        &rcfg,
        &table,
        full(b"d", id),
        &|c| dev.raw(c),
        &mut no_tamper,
    )
    .unwrap()
}

/// A sealer and an opener for the next unused stream id, from the
/// initiator to the responder.
fn next_stream(
    i: &mut InitiatorDone,
    r: &mut ResponderDone,
    id: &mut u32,
) -> (RecordSealer, RecordOpener) {
    *id += 1;
    (
        i.session.sealer(*id).unwrap(),
        r.session.opener(*id).unwrap(),
    )
}

#[test]
fn tampered_replayed_and_reordered_records_are_refused() {
    let (mut i, mut r) = session();
    let mut id = 0;
    let payload = b"payload bytes";
    for pos in 0..RECORD_OVERHEAD + payload.len() {
        for mask in [0x01u8, 0x80] {
            // a refused record ends its stream, so every copy gets its own
            let (mut s, mut o) = next_stream(&mut i, &mut r, &mut id);
            let mut bad = Vec::new();
            s.seal(payload, &mut bad).unwrap();
            bad[pos] ^= mask;
            let got = o.open(&mut bad);
            assert!(
                matches!(got, Err(E2eError::BadRecord | E2eError::Replay)),
                "byte {pos} mask {mask:#x}: {got:?}"
            );
        }
    }

    let (mut sealer, mut opener) = next_stream(&mut i, &mut r, &mut id);
    let mut good = Vec::new();
    sealer.seal(payload, &mut good).unwrap();
    assert!(
        opener
            .open(&mut good[..RECORD_HEADER_LEN + 15].to_vec())
            .is_err()
    );
    assert_eq!(opener.open(&mut good.clone()).unwrap(), payload);
    // replay
    assert_eq!(opener.open(&mut good.clone()), Err(E2eError::Replay));
    // reorder: the second record arrives before the first
    let (mut a, mut b) = (Vec::new(), Vec::new());
    sealer.seal(b"second", &mut a).unwrap();
    sealer.seal(b"third", &mut b).unwrap();
    // a refused record is zeroed in place, so open a copy
    assert_eq!(opener.open(&mut b.clone()), Err(E2eError::BadRecord));
    assert_eq!(opener.open(&mut a).unwrap(), b"second");
    assert_eq!(opener.open(&mut b).unwrap(), b"third");
    assert_eq!(opener.open(&mut a), Err(E2eError::Replay));
    // a record of another stream or the other direction
    let mut other = Vec::new();
    i.session
        .sealer(id + 2)
        .unwrap()
        .seal(b"x", &mut other)
        .unwrap();
    assert_eq!(
        r.session.opener(id + 1).unwrap().open(&mut other),
        Err(E2eError::BadRecord)
    );
    let mut back = Vec::new();
    r.session
        .sealer(id + 3)
        .unwrap()
        .seal(b"x", &mut back)
        .unwrap();
    assert_eq!(
        r.session.opener(id + 3).unwrap().open(&mut back),
        Err(E2eError::BadRecord)
    );
}

#[test]
fn dropping_a_middle_record_is_refused() {
    let (mut i, mut r) = session();
    let mut id = 0;
    let (mut s, mut o) = next_stream(&mut i, &mut r, &mut id);
    let recs = seal_each(&mut s, 3);
    assert_eq!(o.open(&mut recs[0].clone()).unwrap(), b"r0");
    // the relay drops r1: r2's counter still increases, but it binds r1's
    assert_eq!(o.open(&mut recs[2].clone()), Err(E2eError::BadRecord));
    // dropping the very first record is caught the same way
    let (mut s, mut o) = next_stream(&mut i, &mut r, &mut id);
    let recs = seal_each(&mut s, 2);
    assert_eq!(o.open(&mut recs[1].clone()), Err(E2eError::BadRecord));
}

fn seal_each(s: &mut RecordSealer, n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|k| {
            let mut rec = Vec::new();
            s.seal(format!("r{k}").as_bytes(), &mut rec).unwrap();
            rec
        })
        .collect()
}

#[test]
fn dropping_the_last_records_before_a_generation_jump_is_refused() {
    let (mut i, mut r) = session();
    let (mut s, mut o) = next_stream(&mut i, &mut r, &mut 2);
    let t0 = Instant::now();
    let mut recs = Vec::new();
    for (k, at) in [t0, t0, t0, t0 + MAX_RECORD_AGE].into_iter().enumerate() {
        let mut rec = Vec::new();
        s.seal_at(at, format!("r{k}").as_bytes(), &mut rec).unwrap();
        recs.push(rec);
    }
    assert_eq!(
        u64::from_be_bytes(recs[3][..8].try_into().unwrap()),
        RECORDS_PER_KEY
    );
    assert_eq!(o.open_at(t0, &mut recs[0].clone()).unwrap(), b"r0");
    // r1 and r2 are dropped; the first record of the next generation
    // binds r2's counter and is refused
    let at = t0 + MAX_RECORD_AGE;
    assert_eq!(
        o.open_at(at, &mut recs[3].clone()),
        Err(E2eError::BadRecord)
    );
    assert_eq!(o.generation(), 0);
    for rec in &recs[1..] {
        assert!(o.open_at(at, &mut rec.clone()).is_ok());
    }
    assert_eq!(o.generation(), 1);
}

#[test]
fn the_end_record_proves_nothing_was_cut_off() {
    let (mut i, mut r) = session();
    let mut id = 0;
    // each case gets its own stream carrying a, b and the end record
    let mut stream = |i: &mut InitiatorDone, r: &mut ResponderDone| {
        let (mut s, o) = next_stream(i, r, &mut id);
        let (mut a, mut b, mut end) = (Vec::new(), Vec::new(), Vec::new());
        s.seal(b"a", &mut a).unwrap();
        s.seal(b"b", &mut b).unwrap();
        s.seal_end(&mut end).unwrap();
        assert_eq!(s.seal(b"late", &mut Vec::new()), Err(E2eError::Ended));
        assert_eq!(s.seal_end(&mut Vec::new()), Err(E2eError::Ended));
        (o, a, b, end)
    };

    // without the end record a closed transport is not a clean end
    let (mut o, mut a, mut b, end) = stream(&mut i, &mut r);
    o.open(&mut a).unwrap();
    o.open(&mut b).unwrap();
    assert!(!o.is_ended());
    assert_eq!(o.open(&mut end.clone()).unwrap(), b"");
    assert!(o.is_ended());
    assert_eq!(o.open(&mut end.clone()), Err(E2eError::Ended));

    // a relay that cuts the last data record cannot end the stream
    let (mut o, mut a, _, mut end) = stream(&mut i, &mut r);
    o.open(&mut a).unwrap();
    assert_eq!(o.open(&mut end), Err(E2eError::BadRecord));
    assert!(!o.is_ended());
    // nor can a tampered end record
    let len = end.len();
    for pos in 0..len {
        let (mut o, mut a, mut b, mut bad) = stream(&mut i, &mut r);
        o.open(&mut a).unwrap();
        o.open(&mut b).unwrap();
        bad[pos] ^= 1;
        assert!(o.open(&mut bad).is_err(), "end byte {pos}");
        assert!(!o.is_ended());
    }
}

#[test]
fn stream_ids_only_increase_per_direction() {
    let (mut i, mut r) = session();
    assert!(i.session.sealer(9).is_ok());
    assert_eq!(i.session.sealer(9).err(), Some(E2eError::StreamInUse));
    assert_eq!(i.session.sealer(3).err(), Some(E2eError::StreamInUse));
    assert!(i.session.sealer(10).is_ok());
    // the other end, and the other direction, count apart
    assert!(r.session.sealer(9).is_ok());
    assert!(i.session.opener(9).is_ok());
    assert!(i.session.sealer(u32::MAX).is_ok());
    assert_eq!(
        i.session.sealer(u32::MAX).err(),
        Some(E2eError::StreamInUse)
    );
}

#[test]
fn a_replayed_stream_is_refused_a_second_opener() {
    let (mut i, mut r) = session();
    let mut s = i.session.sealer(4).unwrap();
    let mut o = r.session.opener(4).unwrap();
    let mut rec = Vec::new();
    s.seal(b"run this", &mut rec).unwrap();
    assert_eq!(o.open(&mut rec.clone()).unwrap(), b"run this");
    // the relay sends the whole stream again: no opener accepts it
    assert_eq!(r.session.opener(4).err(), Some(E2eError::StreamInUse));
    assert_eq!(r.session.opener(2).err(), Some(E2eError::StreamInUse));
    assert_eq!(o.open(&mut rec.clone()), Err(E2eError::Replay));
    // a later stream id still gets an opener, which the record does not fit
    let mut later = r.session.opener(5).unwrap();
    assert_eq!(later.open(&mut rec), Err(E2eError::BadRecord));
}
