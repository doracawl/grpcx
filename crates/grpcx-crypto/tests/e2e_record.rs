//! Record layer behaviour over a real session: time-driven key
//! changes and many streams.

mod e2e_common;

use e2e_common::*;
use grpcx_crypto::e2e::{
    MAX_RECORD_AGE, OPENER_KEY_GRACE, ProofForm, RECORD_OVERHEAD, RECORDS_PER_KEY,
};
use std::time::{Duration, Instant};

#[test]
fn an_hour_old_key_is_replaced_and_the_peer_follows() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let (mut i, mut r) = run(
        &rcfg,
        &table,
        full(b"d", identity_of(&rcfg)),
        &|c| dev.raw(c),
        &mut no_tamper,
    )
    .unwrap();
    let mut s = r.session.sealer(1).unwrap();
    let mut o = i.session.opener(1).unwrap();
    let t0 = Instant::now();
    let mut recs = Vec::new();
    for (k, at) in [
        Duration::ZERO,
        Duration::from_secs(5),
        MAX_RECORD_AGE,
        MAX_RECORD_AGE * 2,
    ]
    .into_iter()
    .enumerate()
    {
        let mut rec = Vec::new();
        s.seal_at(t0 + at, format!("r{k}").as_bytes(), &mut rec)
            .unwrap();
        assert_eq!(rec.len(), 2 + RECORD_OVERHEAD);
        recs.push(rec);
    }
    let counters: Vec<u64> = recs
        .iter()
        .map(|r| u64::from_be_bytes(r[..8].try_into().unwrap()))
        .collect();
    assert_eq!(counters, [0, 1, RECORDS_PER_KEY, 2 * RECORDS_PER_KEY]);
    for (k, mut rec) in recs.into_iter().enumerate() {
        assert_eq!(o.open(&mut rec).unwrap(), format!("r{k}").as_bytes());
    }
    assert_eq!(o.generation(), 2);
    assert_eq!(s.generation(), 2);
}

#[test]
fn empty_and_large_records_round_trip() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let (mut i, mut r) = run(
        &rcfg,
        &table,
        full(b"d", identity_of(&rcfg)),
        &|c| dev.der(c),
        &mut no_tamper,
    )
    .unwrap();
    let mut s = i.session.sealer(u32::MAX).unwrap();
    let mut o = r.session.opener(u32::MAX).unwrap();
    let big = vec![0xab; 1 << 20];
    for p in [&[][..], &big[..]] {
        let mut rec = Vec::new();
        s.seal(p, &mut rec).unwrap();
        assert_eq!(o.open(&mut rec).unwrap(), p);
    }
}

#[test]
fn idle_ends_retire_a_used_key_at_their_deadlines() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let (mut i, mut r) = run(
        &rcfg,
        &table,
        full(b"d", identity_of(&rcfg)),
        &|c| dev.raw(c),
        &mut no_tamper,
    )
    .unwrap();
    let mut s = i.session.sealer(2).unwrap();
    let mut o = r.session.opener(2).unwrap();
    let t0 = Instant::now();
    // a key that has sealed or opened nothing has no deadline
    assert_eq!(s.rekey_deadline(), None);
    assert_eq!(o.rekey_deadline(), None);
    assert!(!s.rekey_if_due(t0 + MAX_RECORD_AGE * 9).unwrap());
    assert!(!o.rekey_if_due(t0 + MAX_RECORD_AGE * 9));

    let mut rec = Vec::new();
    s.seal_at(t0, b"a", &mut rec).unwrap();
    assert_eq!(o.open_at(t0, &mut rec).unwrap(), b"a");
    assert_eq!(s.rekey_deadline(), Some(t0 + MAX_RECORD_AGE));
    let o_due = t0 + MAX_RECORD_AGE + OPENER_KEY_GRACE;
    assert_eq!(o.rekey_deadline(), Some(o_due));

    // both ends idle: each retires its key at its deadline, once
    assert!(!s.rekey_if_due(t0 + MAX_RECORD_AGE / 2).unwrap());
    assert!(s.rekey_if_due(t0 + MAX_RECORD_AGE).unwrap());
    assert_eq!(s.generation(), 1);
    assert_eq!(s.rekey_deadline(), None);
    assert!(!s.rekey_if_due(t0 + MAX_RECORD_AGE * 5).unwrap());
    assert!(!o.rekey_if_due(o_due - Duration::from_secs(1)));
    assert!(o.rekey_if_due(o_due));
    assert_eq!(o.generation(), 1);
    assert!(!o.rekey_if_due(o_due + MAX_RECORD_AGE * 5));

    // the next record is the first of generation 1 and opens
    let later = t0 + MAX_RECORD_AGE * 6;
    let mut rec = Vec::new();
    s.seal_at(later, b"b", &mut rec).unwrap();
    assert_eq!(
        u64::from_be_bytes(rec[..8].try_into().unwrap()),
        RECORDS_PER_KEY
    );
    assert_eq!(o.open_at(later, &mut rec).unwrap(), b"b");
    assert_eq!(o.generation(), 1);
}

#[test]
fn an_opener_that_retired_its_key_follows_a_sender_that_did_not() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let (mut i, mut r) = run(
        &rcfg,
        &table,
        full(b"d", identity_of(&rcfg)),
        &|c| dev.raw(c),
        &mut no_tamper,
    )
    .unwrap();
    let mut s = i.session.sealer(2).unwrap();
    let mut o = r.session.opener(2).unwrap();
    let t0 = Instant::now();
    let mut rec = Vec::new();
    s.seal_at(t0, b"a", &mut rec).unwrap();
    o.open_at(t0, &mut rec).unwrap();
    let due = o.rekey_deadline().unwrap();
    assert!(o.rekey_if_due(due));
    // the sender never ran its timer; its next record jumps anyway
    let mut rec = Vec::new();
    s.seal_at(due, b"b", &mut rec).unwrap();
    assert_eq!(o.open_at(due, &mut rec).unwrap(), b"b");
}
