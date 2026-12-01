//! Record layer behaviour over a real session: time-driven key
//! changes and many streams.

mod e2e_common;

use e2e_common::*;
use grpcx_crypto::e2e::{MAX_RECORD_AGE, ProofForm, RECORD_OVERHEAD, RECORDS_PER_KEY};
use std::time::{Duration, Instant};

#[test]
fn an_hour_old_key_is_replaced_and_the_peer_follows() {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let (i, r) = run(
        &rcfg,
        &table,
        full(b"d", identity_of(&rcfg)),
        &|c| dev.raw(c),
        &mut no_tamper,
    )
    .unwrap();
    let mut s = r.session.sealer(1);
    let mut o = i.session.opener(1);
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
    let (i, r) = run(
        &rcfg,
        &table,
        full(b"d", identity_of(&rcfg)),
        &|c| dev.der(c),
        &mut no_tamper,
    )
    .unwrap();
    let mut s = i.session.sealer(u32::MAX);
    let mut o = r.session.opener(u32::MAX);
    let big = vec![0xab; 1 << 20];
    for p in [&[][..], &big[..]] {
        let mut rec = Vec::new();
        s.seal(p, &mut rec).unwrap();
        assert_eq!(o.open(&mut rec).unwrap(), p);
    }
}
