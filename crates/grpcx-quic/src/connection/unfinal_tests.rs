//! Which of our streams count toward the bound on streams
//! whose final size the peer withholds: only those we closed;
//! and lower ids of ours the peer learns of implicitly still
//! return the credit of bytes sent on them.

use super::StreamBlocked;
use super::held_stream_tests::{
    client_owed_final_sizes, client_with_peer_limit, sent_spans, sent_stream_ctrl,
};
use super::hostile_tests::{data, reset};
use crate::StreamId;
use crate::transport_params::DEFAULT_MAX_STREAMS_BIDI;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// Send until nothing more goes; the stream ids that went.
fn drain_spans(c: &mut super::Connection) -> BTreeSet<u64> {
    let mut sids = BTreeSet::new();
    loop {
        let spans = sent_spans(c);
        if spans.is_empty() {
            return sids;
        }
        sids.extend(spans.iter().map(|s| s.sid));
    }
}

#[test]
fn live_streams_beyond_the_bound_all_open() {
    let mut c = client_with_peer_limit(1000);
    let n = DEFAULT_MAX_STREAMS_BIDI + 72;
    let ours: Vec<StreamId> = (0..n).map(|_| c.open_bi()).collect();
    for &sid in &ours {
        c.write_stream(sid, b"request", false).unwrap();
    }
    // none of them has a final size from the peer, none is held
    let sent = drain_spans(&mut c);
    assert_eq!(sent.len() as u64, n);
    for &sid in &ours {
        assert_eq!(c.stream_blocked(sid), None);
    }
    assert_eq!(c.flow.closed_unfinal_ours, 0);
}

#[test]
fn closed_streams_awaiting_final_sizes_hold_new_ones_one_per_final_size() {
    let mut c = client_with_peer_limit(1000);
    let ours: Vec<StreamId> = (0..DEFAULT_MAX_STREAMS_BIDI).map(|_| c.open_bi()).collect();
    for &sid in &ours {
        c.write_stream(sid, b"request", true).unwrap();
    }
    drain_spans(&mut c);
    // closed, not yet acknowledged: entries kept, each counted
    for &sid in &ours {
        c.close_stream(sid);
        assert!(c.streams.contains_key(&sid.0));
    }
    assert_eq!(c.flow.closed_unfinal_ours, DEFAULT_MAX_STREAMS_BIDI);
    let held: Vec<StreamId> = (0..3).map(|_| c.open_bi()).collect();
    for &sid in &held {
        c.write_stream(sid, b"x", true).unwrap();
        c.close_stream(sid);
        assert_eq!(
            c.stream_blocked(sid),
            Some(StreamBlocked::PeerWithholdsFinalSizes)
        );
    }
    assert!(sent_spans(&mut c).is_empty());
    // the peer's FIN on one gives its final size: exactly one opens
    data(&mut c, ours[0].0, 0, 5, true).unwrap();
    assert_eq!(c.flow.closed_unfinal_ours, DEFAULT_MAX_STREAMS_BIDI - 1);
    let sent = drain_spans(&mut c);
    assert_eq!(sent.into_iter().collect::<Vec<_>>(), [held[0].0]);
    assert_eq!(c.flow.closed_unfinal_ours, DEFAULT_MAX_STREAMS_BIDI);
    assert_eq!(
        c.stream_blocked(held[1]),
        Some(StreamBlocked::PeerWithholdsFinalSizes)
    );
}

#[test]
fn a_live_stream_starts_counting_when_closed() {
    let (mut c, _) = client_owed_final_sizes();
    let reclaimed = c.flow.reclaimed_ours;
    // one record short of the bound: a stream opens
    reset(&mut c, 0, 0).unwrap();
    let live = c.open_bi();
    c.write_stream(live, b"x", false).unwrap();
    assert_eq!(drain_spans(&mut c).len(), 1);
    let next = c.open_bi();
    assert_eq!(c.stream_blocked(next), None);
    // closing it while the peer's side is open fills the bound
    c.close_stream(live);
    assert_eq!(
        c.flow.reclaimed_ours + c.flow.closed_unfinal_ours,
        reclaimed
    );
    assert_eq!(
        c.stream_blocked(next),
        Some(StreamBlocked::PeerWithholdsFinalSizes)
    );
}

#[test]
fn bytes_on_a_stream_reclaimed_before_a_higher_one_went_out_return_their_credit() {
    let mut c = client_with_peer_limit(1000);
    let a = c.open_bi();
    let b = c.open_bi();
    // closed before anything named it: no entry, no record
    c.close_stream(a);
    assert!(!c.streams.contains_key(&a.0));
    assert!(c.flow.reclaimed.is_empty());
    c.write_stream(b, b"x", false).unwrap();
    assert_eq!(sent_spans(&mut c).len(), 1);
    // stream 4 on the wire opens 0 for the peer, which sends on it
    data(&mut c, a.0, 0, 10, false).unwrap();
    reset(&mut c, a.0, 30).unwrap();
    assert_eq!(c.flow.recv_highest, 30);
    assert_eq!(c.flow.recv_consumed, 30);
    assert!(c.flow.reclaimed.is_empty());
    // the record never counted toward the bound on new streams
    assert_eq!(c.flow.reclaimed_ours, 0);
}

#[test]
fn a_lower_stream_closed_after_a_higher_one_went_out_keeps_a_record() {
    let mut c = client_with_peer_limit(1000);
    let a = c.open_bi();
    let b = c.open_bi();
    c.write_stream(b, b"x", false).unwrap();
    assert_eq!(sent_spans(&mut c).len(), 1);
    assert!(c.streams[&a.0].opened);
    c.close_stream(a);
    assert!(!c.streams.contains_key(&a.0));
    assert_eq!(c.flow.reclaimed.len(), 1);
    reset(&mut c, a.0, 20).unwrap();
    assert_eq!(c.flow.recv_highest, 20);
    assert_eq!(c.flow.recv_consumed, 20);
    assert!(c.flow.reclaimed.is_empty());
}

#[test]
fn a_held_stream_cancelled_and_opened_by_a_reset_counts_once() {
    let (mut c, ours) = client_owed_final_sizes();
    let held = c.open_bi();
    c.cancel_stream(held, 0);
    assert!(sent_stream_ctrl(&mut c).is_empty());
    reset(&mut c, ours[0].0, 0).unwrap();
    assert_eq!(sent_stream_ctrl(&mut c).len(), 2);
    assert_eq!(c.flow.closed_unfinal_ours, 1);
    c.close_stream(held);
    c.reap_closed_streams();
    assert_eq!(
        c.flow.reclaimed_ours + c.flow.closed_unfinal_ours,
        DEFAULT_MAX_STREAMS_BIDI
    );
}
