//! Stream ids: a sealer per id in increasing order, an opener per id
//! in any order within a window below the highest id opened.

mod e2e_common;

use e2e_common::*;
use grpcx_crypto::e2e::{E2eError, OPENER_WINDOW};

#[test]
fn sealer_ids_only_increase_per_direction() {
    let (mut i, mut r) = session();
    assert!(i.session.sealer(9).is_ok());
    assert_eq!(i.session.sealer(9).err(), Some(E2eError::StreamInUse));
    assert_eq!(i.session.sealer(3).err(), Some(E2eError::StreamInUse));
    assert!(i.session.sealer(10).is_ok());
    // the other end, and the other direction, count apart
    assert!(r.session.sealer(9).is_ok());
    assert!(i.session.opener(9).is_ok());
}

#[test]
fn next_sealer_hands_out_ids_in_order() {
    let (mut i, mut r) = session();
    let (a, mut s) = i.session.next_sealer().unwrap();
    let (b, _) = i.session.next_sealer().unwrap();
    assert_eq!((a, b), (0, 1));
    assert!(i.session.sealer(7).is_ok());
    assert_eq!(i.session.next_sealer().unwrap().0, 8);
    let mut o = r.session.opener(a).unwrap();
    let mut rec = Vec::new();
    s.seal(b"call", &mut rec).unwrap();
    assert_eq!(o.open(&mut rec).unwrap(), b"call");
}

#[test]
fn the_last_stream_id_uses_up_the_direction() {
    let (mut i, _) = session();
    // u32::MAX is a valid id, but after it this direction has no ids
    // left: only a new handshake (or a resume) gives fresh ones
    assert!(i.session.sealer(u32::MAX).is_ok());
    assert_eq!(
        i.session.sealer(u32::MAX).err(),
        Some(E2eError::StreamInUse)
    );
    assert_eq!(i.session.next_sealer().err(), Some(E2eError::Exhausted));
}

#[test]
fn openers_accept_streams_out_of_order() {
    let (mut i, mut r) = session();
    let (n, mut sn) = i.session.next_sealer().unwrap();
    let (n1, mut sn1) = i.session.next_sealer().unwrap();
    // stream n+1's first record arrives before stream n's
    let mut o1 = r.session.opener(n1).unwrap();
    let mut o = r.session.opener(n).unwrap();
    let mut rec = Vec::new();
    sn1.seal(b"second call", &mut rec).unwrap();
    assert_eq!(o1.open(&mut rec).unwrap(), b"second call");
    rec.clear();
    sn.seal(b"first call", &mut rec).unwrap();
    assert_eq!(o.open(&mut rec).unwrap(), b"first call");
    // each still gets one opener
    assert_eq!(r.session.opener(n).err(), Some(E2eError::StreamInUse));
    assert_eq!(r.session.opener(n1).err(), Some(E2eError::StreamInUse));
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
    assert_eq!(o.open(&mut rec.clone()), Err(E2eError::Replay));
    // another id gets an opener, which the record does not fit
    let mut other = r.session.opener(2).unwrap();
    assert_eq!(other.open(&mut rec), Err(E2eError::BadRecord));
}

#[test]
fn ids_that_leave_the_window_are_refused_for_good() {
    let (_, mut r) = session();
    r.session.opener(10).unwrap();
    // 11 is never opened; the window then slides past both
    let top = 11 + OPENER_WINDOW;
    r.session.opener(top - 1).unwrap();
    assert!(r.session.opener(12).is_ok());
    r.session.opener(top).unwrap();
    // the window is now [top - OPENER_WINDOW + 1, top] = [12, top]
    assert_eq!(r.session.opener(10).err(), Some(E2eError::StreamInUse));
    assert_eq!(r.session.opener(11).err(), Some(E2eError::StreamInUse));
    assert_eq!(r.session.opener(12).err(), Some(E2eError::StreamInUse));
    assert!(r.session.opener(13).is_ok());
    // a jump far ahead drops the whole window
    r.session.opener(top + 10 * OPENER_WINDOW).unwrap();
    assert_eq!(r.session.opener(14).err(), Some(E2eError::StreamInUse));
    assert_eq!(r.session.opener(top).err(), Some(E2eError::StreamInUse));
}
