//! Our streams held back by the peer: past its stream limit
//! (STREAMS_BLOCKED, MAX_STREAMS), or while it withholds the
//! final sizes of ours; frames fed straight into a client
//! connection as in the hostile-peer tests.

use super::flow::PeerParams;
use super::hostile_tests::{
    CONN, STREAM, assert_credit_returned, cancel_and_reclaim, client, client_with, data, reset,
};
use super::{Connection, StreamBlocked};
use crate::frame::Frame;
use crate::transport_params::{DEFAULT_MAX_STREAMS_BIDI, TransportParams};
use crate::{Error, StreamId};
use alloc::vec;
use alloc::vec::Vec;

/// A client whose peer (the server) allows `bidi` of our
/// streams and full credit.
pub(super) fn client_with_peer_limit(bidi: u64) -> Connection {
    let mut c = client();
    let peer = TransportParams {
        initial_max_streams_bidi: bidi,
        ..TransportParams::with_windows(1 << 20, 1 << 24)
    };
    c.flow.peer = PeerParams::Known(peer);
    c.flow.send_max = 1 << 24;
    c.stream_ids.set_peer(Some(peer));
    c
}

fn sent_ctrl(c: &mut Connection) -> Vec<Frame> {
    let mut packet = Vec::new();
    c.push_ctrl_frames(&mut packet, 0).unwrap()
}

/// The control frames sent now that name a stream.
pub(super) fn sent_stream_ctrl(c: &mut Connection) -> Vec<Frame> {
    let mut sent = sent_ctrl(c);
    sent.retain(|f| super::send_streams::ctrl_stream(f).is_some());
    sent
}

#[test]
fn a_cancelled_stream_past_the_peer_limit_resets_only_once_it_is_open() {
    let mut c = client_with_peer_limit(1);
    let a = c.open_bi();
    let b = c.open_bi();
    c.write_stream(b, b"held", false).unwrap();
    c.cancel_stream(b, 0);
    c.cancel_stream(a, 0);
    let first = sent_stream_ctrl(&mut c);
    // stream 4 is past the peer's limit of one: nothing names it
    assert_eq!(first.len(), 2);
    assert!(
        first
            .iter()
            .all(|f| super::send_streams::ctrl_stream(f) == Some(a.0))
    );
    assert_eq!(c.pending_ctrl.len(), 2);
    // closing it keeps the entry: its frames still have to go
    c.close_stream(b);
    assert!(c.streams.contains_key(&b.0));
    c.handle_frame(&Frame::MaxStreams { bidi: true, max: 2 })
        .unwrap();
    let second = sent_stream_ctrl(&mut c);
    assert_eq!(second.len(), 2);
    assert!(second.contains(&Frame::ResetStream {
        stream_id: b,
        application_error_code: 0,
        final_size: 0,
    }));
    // the peer answers: entry gone, no record left
    reset(&mut c, b.0, 0).unwrap();
    assert!(!c.streams.contains_key(&b.0));
    assert!(c.flow.reclaimed.is_empty());
}

#[test]
fn our_streams_past_the_peer_limit_report_it_and_send_streams_blocked() {
    let mut c = client_with_peer_limit(1);
    let a = c.open_bi();
    assert_eq!(c.stream_blocked(a), None);
    assert!(c.pending_ctrl.is_empty());
    let b = c.open_bi();
    let _ = c.open_bi();
    assert_eq!(c.stream_blocked(b), Some(StreamBlocked::PeerStreamLimit));
    assert_eq!(c.stream_send_capacity(b), 0);
    assert!(c.stream_send_capacity(a) > 0);
    // one STREAMS_BLOCKED per limit value
    let blocked = |c: &Connection| -> Vec<Frame> {
        c.pending_ctrl
            .iter()
            .filter(|f| matches!(f, Frame::StreamsBlocked { .. }))
            .cloned()
            .collect()
    };
    assert_eq!(
        blocked(&c),
        vec![Frame::StreamsBlocked {
            bidi: true,
            stream_limit: 1
        }]
    );
    assert_eq!(sent_ctrl(&mut c).len(), 1);
    // raised, but stream 8 is still past it
    c.handle_frame(&Frame::MaxStreams { bidi: true, max: 2 })
        .unwrap();
    assert_eq!(c.stream_blocked(b), None);
    assert_eq!(
        blocked(&c),
        vec![Frame::StreamsBlocked {
            bidi: true,
            stream_limit: 2
        }]
    );
    sent_ctrl(&mut c);
    c.handle_frame(&Frame::MaxStreams { bidi: true, max: 3 })
        .unwrap();
    assert!(blocked(&c).is_empty());
}

#[test]
fn a_peer_withholding_final_sizes_bounds_the_reclaimed_records() {
    let bidi = 8;
    let mut c = client_with(TransportParams {
        initial_max_streams_bidi: bidi,
        ..TransportParams::with_windows(STREAM, CONN)
    });
    for i in 0..bidi {
        let sid = 1 + 4 * i;
        data(&mut c, sid, 0, 10, false).unwrap();
        cancel_and_reclaim(&mut c, sid);
    }
    // no final size yet: no stream count re-granted
    assert_eq!(c.flow.reclaimed.len() as u64, bidi);
    assert!(
        !c.pending_ctrl
            .iter()
            .any(|f| matches!(f, Frame::MaxStreams { .. }))
    );
    assert_eq!(
        data(&mut c, 1 + 4 * bidi, 0, 1, false),
        Err(Error::StreamLimit)
    );
    // the final sizes arrive: the count is re-granted
    for i in 0..bidi {
        reset(&mut c, 1 + 4 * i, 10).unwrap();
    }
    assert!(c.flow.reclaimed.is_empty());
    assert_credit_returned(&c);
    data(&mut c, 1 + 4 * bidi, 0, 1, false).unwrap();
}

/// A client with `DEFAULT_MAX_STREAMS_BIDI` streams of ours
/// opened on the wire, cancelled and reclaimed, none with the
/// peer's final size.
pub(super) fn client_owed_final_sizes() -> (Connection, Vec<StreamId>) {
    let mut c = client_with_peer_limit(1000);
    let mut ours = Vec::new();
    for _ in 0..DEFAULT_MAX_STREAMS_BIDI {
        let sid = c.open_bi();
        c.cancel_stream(sid, 0);
        assert_eq!(sent_stream_ctrl(&mut c).len(), 2);
        c.close_stream(sid);
        assert!(!c.streams.contains_key(&sid.0));
        ours.push(sid);
    }
    assert_eq!(c.flow.reclaimed_ours, DEFAULT_MAX_STREAMS_BIDI);
    (c, ours)
}

pub(super) fn sent_spans(c: &mut Connection) -> Vec<super::RetransmitSpan> {
    let mut packet = Vec::new();
    let mut spans = Vec::new();
    c.push_new_stream_frames(&mut packet, 0, &mut spans)
        .unwrap();
    spans
}

#[test]
fn our_new_streams_wait_while_the_peer_withholds_final_sizes() {
    let (mut c, ours) = client_owed_final_sizes();
    let next = c.open_bi();
    c.write_stream(next, b"x", false).unwrap();
    assert_eq!(
        c.stream_blocked(next),
        Some(StreamBlocked::PeerWithholdsFinalSizes)
    );
    assert_eq!(c.stream_send_capacity(next), 0);
    assert!(sent_spans(&mut c).is_empty());
    reset(&mut c, ours[0].0, 0).unwrap();
    assert_eq!(c.stream_blocked(next), None);
    let spans = sent_spans(&mut c);
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].sid, next.0);
}

#[test]
fn a_stream_cancelled_while_held_sends_nothing_and_adds_no_record() {
    let (mut c, ours) = client_owed_final_sizes();
    let held: Vec<StreamId> = (0..3).map(|_| c.open_bi()).collect();
    for &sid in &held {
        c.write_stream(sid, b"x", false).unwrap();
        c.cancel_stream(sid, 0);
        c.close_stream(sid);
    }
    assert!(sent_stream_ctrl(&mut c).is_empty());
    assert!(sent_spans(&mut c).is_empty());
    c.reap_closed_streams();
    assert_eq!(c.flow.reclaimed_ours, DEFAULT_MAX_STREAMS_BIDI);
    // one final size arrives: one held stream opens, not all three
    reset(&mut c, ours[0].0, 0).unwrap();
    let sent = sent_stream_ctrl(&mut c);
    assert_eq!(sent.len(), 2);
    assert!(
        sent.iter()
            .all(|f| super::send_streams::ctrl_stream(f) == Some(held[0].0))
    );
    assert!(sent_stream_ctrl(&mut c).is_empty());
    // held[0] is open now and counts until the peer answers it
    c.reap_closed_streams();
    assert_eq!(c.flow.reclaimed_ours, DEFAULT_MAX_STREAMS_BIDI - 1);
    for sid in [held[1], held[2]] {
        assert!(c.streams.contains_key(&sid.0));
        assert_eq!(
            c.stream_blocked(sid),
            Some(StreamBlocked::PeerWithholdsFinalSizes)
        );
    }
    // its answer gives a final size: the next one opens
    reset(&mut c, held[0].0, 0).unwrap();
    let sent = sent_stream_ctrl(&mut c);
    assert_eq!(sent.len(), 2);
    assert!(
        sent.iter()
            .all(|f| super::send_streams::ctrl_stream(f) == Some(held[1].0))
    );
    assert!(c.flow.reclaimed.len() as u64 <= DEFAULT_MAX_STREAMS_BIDI);
}

#[test]
fn a_stream_closed_while_held_waits_with_its_cancel() {
    let (mut c, ours) = client_owed_final_sizes();
    let sid = c.open_bi();
    c.close_stream(sid);
    c.reap_closed_streams();
    assert!(c.streams.contains_key(&sid.0));
    assert!(sent_stream_ctrl(&mut c).is_empty());
    assert_eq!(c.flow.reclaimed_ours, DEFAULT_MAX_STREAMS_BIDI);
    reset(&mut c, ours[0].0, 0).unwrap();
    assert_eq!(sent_stream_ctrl(&mut c).len(), 2);
}
