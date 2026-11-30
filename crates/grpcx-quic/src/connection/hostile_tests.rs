//! A peer that breaks the stream and flow-control rules:
//! frames fed straight into a client connection whose peer
//! (the server) initiates bidi ids 1, 5, 9… and uni ids
//! 3, 7…; the client's own ids are 0, 4… and 2, 6….

use super::flow::PeerParams;
use super::{Connection, EncryptionLevel};
use crate::frame::Frame;
use crate::packet::{LongHeader, LongHeaderType};
use crate::transport_params::{DEFAULT_MAX_STREAMS_BIDI, TransportParams};
use crate::{ConnectionId, Error, StreamId};
use alloc::vec;
use alloc::vec::Vec;
use grpcx_crypto::TlsConfig;

const STREAM: u64 = 1000;
const CONN: u64 = 1500;

fn client_with(tp: TransportParams) -> Connection {
    Connection::new_client(&TlsConfig::client(), "hostile.example", tp.encode()).expect("client")
}

fn client() -> Connection {
    client_with(TransportParams::with_windows(STREAM, CONN))
}

fn data(c: &mut Connection, sid: u64, offset: u64, len: usize, fin: bool) -> Result<(), Error> {
    c.accept_stream_data(sid, offset, &vec![7u8; len], fin)
}

fn reset(c: &mut Connection, sid: u64, final_size: u64) -> Result<(), Error> {
    c.handle_frame(&Frame::ResetStream {
        stream_id: StreamId(sid),
        application_error_code: 0,
        final_size,
    })
}

/// Connection credit is whole: every counted byte has been
/// returned and the limit sits one window past it.
fn assert_credit_returned(c: &Connection) {
    assert_eq!(c.flow.recv_consumed, c.flow.recv_highest);
    assert!(c.flow.recv_max >= c.flow.recv_consumed + CONN / 2);
}

#[test]
fn reset_final_size_above_the_stream_window_is_a_flow_control_error() {
    let mut c = client();
    assert_eq!(reset(&mut c, 1, STREAM + 1), Err(Error::FlowControl));
    // same for a stream that has an entry
    let mut c = client();
    data(&mut c, 1, 0, 10, false).unwrap();
    assert_eq!(reset(&mut c, 1, STREAM + 1), Err(Error::FlowControl));
}

#[test]
fn reset_final_size_above_the_connection_window_is_a_flow_control_error() {
    let mut c = client();
    data(&mut c, 1, 0, 900, false).unwrap();
    assert_eq!(reset(&mut c, 5, 700), Err(Error::FlowControl));
    let mut c = client();
    data(&mut c, 1, 0, 900, false).unwrap();
    data(&mut c, 5, 0, 10, false).unwrap();
    assert_eq!(reset(&mut c, 5, 700), Err(Error::FlowControl));
}

#[test]
fn reset_final_size_below_the_received_data_is_a_final_size_error() {
    let mut c = client();
    data(&mut c, 1, 0, 500, false).unwrap();
    assert_eq!(reset(&mut c, 1, 400), Err(Error::FinalSize));
}

#[test]
fn reset_final_size_conflicting_with_fin_is_a_final_size_error() {
    let mut c = client();
    data(&mut c, 1, 0, 300, true).unwrap();
    assert_eq!(reset(&mut c, 1, 350), Err(Error::FinalSize));
    let mut c = client();
    data(&mut c, 1, 0, 300, true).unwrap();
    assert_eq!(reset(&mut c, 1, 300), Ok(()));
    // a second reset that moves the final size
    assert_eq!(reset(&mut c, 1, 299), Err(Error::FinalSize));
    // data past it after the reset
    assert_eq!(data(&mut c, 1, 300, 1, false), Err(Error::FinalSize));
}

#[test]
fn data_past_a_known_final_size_is_a_final_size_error() {
    let mut c = client();
    data(&mut c, 1, 0, 300, true).unwrap();
    assert_eq!(data(&mut c, 1, 300, 10, false), Err(Error::FinalSize));
    let mut c = client();
    data(&mut c, 1, 0, 300, true).unwrap();
    assert_eq!(data(&mut c, 1, 0, 200, true), Err(Error::FinalSize));
    let mut c = client();
    data(&mut c, 1, 0, 300, false).unwrap();
    assert_eq!(data(&mut c, 1, 0, 200, true), Err(Error::FinalSize));
}

#[test]
fn a_valid_reset_returns_its_credit_without_wrapping() {
    let mut c = client();
    data(&mut c, 1, 0, 400, false).unwrap();
    reset(&mut c, 1, 900).unwrap();
    assert_eq!(c.flow.recv_highest, 900);
    assert_credit_returned(&c);
}

#[test]
fn a_reset_for_a_stream_never_seen_returns_its_credit() {
    let mut c = client();
    reset(&mut c, 9, 900).unwrap();
    reset(&mut c, 9, 900).unwrap();
    assert_eq!(c.flow.recv_highest, 900);
    assert_credit_returned(&c);
    // its trailing data is dropped, not re-opened
    data(&mut c, 9, 0, 900, false).unwrap();
    assert!(!c.streams.contains_key(&9));
}

/// The stream is cancelled with our side fully acknowledged,
/// so it is reclaimed at once while the peer's data is still
/// in flight.
fn cancel_and_reclaim(c: &mut Connection, sid: u64) {
    c.cancel_stream(StreamId(sid), 0);
    c.close_stream(StreamId(sid));
    assert!(!c.streams.contains_key(&sid));
}

#[test]
fn late_data_and_late_reset_on_a_reclaimed_stream_return_their_credit() {
    let mut c = client();
    data(&mut c, 1, 0, 400, false).unwrap();
    cancel_and_reclaim(&mut c, 1);
    data(&mut c, 1, 400, 300, false).unwrap();
    assert_eq!(c.flow.recv_highest, 700);
    assert_credit_returned(&c);
    // the answering reset: the last 200 bytes were lost in flight
    reset(&mut c, 1, 900).unwrap();
    assert_eq!(c.flow.recv_highest, 900);
    assert_credit_returned(&c);
    assert!(c.flow.reclaimed.is_empty());
}

#[test]
fn a_late_reset_below_the_counted_bytes_is_a_final_size_error() {
    let mut c = client();
    data(&mut c, 1, 0, 400, false).unwrap();
    cancel_and_reclaim(&mut c, 1);
    assert_eq!(reset(&mut c, 1, 300), Err(Error::FinalSize));
    let mut c = client();
    data(&mut c, 1, 0, 400, false).unwrap();
    cancel_and_reclaim(&mut c, 1);
    assert_eq!(
        data(&mut c, 1, 0, STREAM as usize + 1, false),
        Err(Error::FlowControl)
    );
}

#[test]
fn many_cancelled_streams_never_exhaust_the_connection_window() {
    let mut c = client_with(TransportParams {
        initial_max_streams_bidi: 8,
        ..TransportParams::with_windows(STREAM, CONN)
    });
    for i in 0..2000u64 {
        let sid = 1 + 4 * i;
        data(&mut c, sid, 0, 600, false).unwrap();
        cancel_and_reclaim(&mut c, sid);
        data(&mut c, sid, 600, 200, false).unwrap();
        reset(&mut c, sid, 1000).unwrap();
        // streams never seen, reset with a full window
        reset(&mut c, sid + 2, 1000).unwrap();
    }
    assert_eq!(c.flow.recv_highest, 2000 * 2000);
    assert_credit_returned(&c);
    assert!(c.flow.reclaimed.is_empty());
    let grants = c
        .pending_ctrl
        .iter()
        .filter(|f| matches!(f, Frame::MaxStreams { .. }))
        .count();
    assert!(grants > 0);
}

#[test]
fn overlapping_fragments_never_store_more_than_the_window() {
    let window = 64 * 1024;
    let mut c = client_with(TransportParams::with_windows(window, 16 * window));
    let mut end = 0;
    for i in 0..20_000u64 {
        let offset = 1 + (i * 37) % (window - 4096);
        data(&mut c, 1, offset, 4000, false).unwrap();
        end = end.max(offset + 4000);
    }
    let stored: usize = c.streams[&1].recv_oob.values().map(Vec::len).sum();
    assert!(stored as u64 <= window, "{stored} bytes parked");
    assert_eq!(c.streams[&1].recv_oob.len(), 1);
    data(&mut c, 1, 0, 1, false).unwrap();
    assert_eq!(c.streams[&1].recv_buf.len() as u64, end);
}

#[test]
fn more_peer_streams_than_announced_is_a_stream_limit_error() {
    let mut c = client_with(TransportParams {
        initial_max_streams_bidi: 2,
        initial_max_streams_uni: 1,
        ..TransportParams::with_windows(STREAM, CONN)
    });
    data(&mut c, 1, 0, 1, false).unwrap();
    data(&mut c, 5, 0, 1, false).unwrap();
    assert_eq!(data(&mut c, 9, 0, 1, false), Err(Error::StreamLimit));
    assert_eq!(reset(&mut c, 9, 0), Err(Error::StreamLimit));
    data(&mut c, 3, 0, 1, false).unwrap();
    assert_eq!(data(&mut c, 7, 0, 1, false), Err(Error::StreamLimit));
    let stop = Frame::StopSending {
        stream_id: StreamId(9),
        application_error_code: 0,
    };
    assert_eq!(c.handle_frame(&stop), Err(Error::StreamLimit));
}

#[test]
fn frames_on_our_streams_never_opened_are_stream_state_errors() {
    let mut c = client();
    assert_eq!(data(&mut c, 0, 0, 1, false), Err(Error::StreamState));
    assert_eq!(reset(&mut c, 4, 0), Err(Error::StreamState));
    let credit = Frame::MaxStreamData {
        stream_id: StreamId(8),
        max_data: 10,
    };
    assert_eq!(c.handle_frame(&credit), Err(Error::StreamState));
    let stop = Frame::StopSending {
        stream_id: StreamId(2),
        application_error_code: 0,
    };
    assert_eq!(c.handle_frame(&stop), Err(Error::StreamState));
    // opened ones are fine
    let bi = c.open_bi();
    data(&mut c, bi.0, 0, 1, false).unwrap();
}

#[test]
fn frames_against_a_stream_direction_are_stream_state_errors() {
    let mut c = client();
    let uni = c.open_uni();
    // our uni stream only sends
    assert_eq!(data(&mut c, uni.0, 0, 1, false), Err(Error::StreamState));
    assert_eq!(reset(&mut c, uni.0, 0), Err(Error::StreamState));
    // the peer's uni stream only receives on our side
    let stop = Frame::StopSending {
        stream_id: StreamId(3),
        application_error_code: 0,
    };
    assert_eq!(c.handle_frame(&stop), Err(Error::StreamState));
}

#[test]
fn stream_data_past_2_62_is_refused() {
    let mut c = client_with(TransportParams::with_windows(u64::MAX, u64::MAX));
    assert_eq!(
        data(&mut c, 1, (1 << 62) - 1, 2, false),
        Err(Error::FlowControl)
    );
}

fn crypto(c: &mut Connection, offset: u64, len: usize) -> Result<(), Error> {
    let cid = ConnectionId {
        bytes: [0; 20],
        len: 0,
    };
    let long = LongHeader {
        type_: LongHeaderType::Initial,
        version: 1,
        dcid: cid,
        scid: cid,
        token: None,
        payload_len: 0,
        packet_number: 0,
        pn_len: 1,
    };
    let frame = Frame::Crypto {
        offset,
        data: vec![7u8; len],
    };
    c.dispatch_frames(EncryptionLevel::Initial, &[frame], &long)
}

#[test]
fn crypto_data_far_ahead_of_the_prefix_is_a_crypto_buffer_error() {
    let mut c = client();
    // out of order, inside the cap: parked
    crypto(&mut c, 1, 1000).unwrap();
    crypto(&mut c, 64 * 1024 - 1000, 1000).unwrap();
    // one byte past the cap
    assert_eq!(
        crypto(&mut c, 64 * 1024 - 1000, 1001),
        Err(Error::CryptoBufferExceeded)
    );
    assert_eq!(
        crypto(&mut c, (1 << 62) - 2, 2),
        Err(Error::CryptoBufferExceeded)
    );
}

#[test]
fn crypto_segments_never_hold_more_than_the_cap() {
    let mut c = client();
    // segments that overlap and grow the merged span: every
    // one either fits under the cap or is refused
    let mut refused = 0;
    for i in 0..10_000u64 {
        match crypto(&mut c, 1 + i * 600, 1200) {
            Ok(()) => {}
            Err(e) => {
                assert_eq!(e, Error::CryptoBufferExceeded);
                refused += 1;
            }
        }
    }
    assert!(refused > 0);
    let parked: usize = c.initial_crypto_oob.values().map(Vec::len).sum();
    assert!(parked <= 64 * 1024, "{parked} bytes parked");
    // many holes are refused too, before the byte cap
    let mut c = client();
    let holes = (0..300u64).map(|i| crypto(&mut c, 2 + 4 * i, 1));
    assert_eq!(
        holes.filter(|r| r.is_err()).count(),
        300 - super::MAX_CRYPTO_PARKED
    );
}

/// A client whose peer (the server) allows `bidi` of our
/// streams and full credit.
fn client_with_peer_limit(bidi: u64) -> Connection {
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

#[test]
fn a_cancelled_stream_past_the_peer_limit_resets_only_once_it_is_open() {
    let mut c = client_with_peer_limit(1);
    let a = c.open_bi();
    let b = c.open_bi();
    c.write_stream(b, b"held", false).unwrap();
    c.cancel_stream(b, 0);
    c.cancel_stream(a, 0);
    let first = sent_ctrl(&mut c);
    // stream 4 is past the peer's limit of one: nothing names it
    assert_eq!(first.len(), 2);
    assert!(
        first
            .iter()
            .all(|f| super::send_streams::ctrl_stream(f) == Some(a.0))
    );
    assert_eq!(c.pending_ctrl.len(), 2);
    c.handle_frame(&Frame::MaxStreams { bidi: true, max: 2 })
        .unwrap();
    let second = sent_ctrl(&mut c);
    assert_eq!(second.len(), 2);
    assert!(second.contains(&Frame::ResetStream {
        stream_id: b,
        application_error_code: 0,
        final_size: 0,
    }));
    // the peer answers and the entry goes
    reset(&mut c, b.0, 0).unwrap();
    assert!(!c.streams.contains_key(&b.0));
    assert!(c.flow.reclaimed.is_empty());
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

#[test]
fn our_new_streams_wait_while_the_peer_withholds_final_sizes() {
    let mut c = client_with_peer_limit(1000);
    let mut ours = Vec::new();
    for _ in 0..DEFAULT_MAX_STREAMS_BIDI {
        let sid = c.open_bi();
        c.cancel_stream(sid, 0);
        c.close_stream(sid);
        ours.push(sid);
    }
    assert_eq!(c.flow.reclaimed_ours, DEFAULT_MAX_STREAMS_BIDI);
    let next = c.open_bi();
    c.write_stream(next, b"x", false).unwrap();
    let mut packet = Vec::new();
    let mut spans = Vec::new();
    c.push_new_stream_frames(&mut packet, 0, &mut spans)
        .unwrap();
    assert!(spans.is_empty());
    reset(&mut c, ours[0].0, 0).unwrap();
    c.push_new_stream_frames(&mut packet, 0, &mut spans)
        .unwrap();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].sid, next.0);
}

#[test]
fn data_past_the_final_size_of_a_reset_and_reaped_stream_is_refused() {
    // reset before any data
    let mut c = client();
    reset(&mut c, 9, 900).unwrap();
    data(&mut c, 9, 0, 900, false).unwrap();
    assert_eq!(data(&mut c, 9, 900, 1, false), Err(Error::FinalSize));
    assert_eq!(data(&mut c, 9, 0, 800, true), Err(Error::FinalSize));
    assert_eq!(reset(&mut c, 9, 800), Err(Error::FinalSize));
    reset(&mut c, 9, 900).unwrap();
    // reset both ways, entry reaped
    let mut c = client();
    data(&mut c, 1, 0, 100, false).unwrap();
    c.cancel_stream(StreamId(1), 0);
    reset(&mut c, 1, 500).unwrap();
    assert!(!c.streams.contains_key(&1));
    data(&mut c, 1, 100, 400, false).unwrap();
    assert_eq!(data(&mut c, 1, 400, 101, false), Err(Error::FinalSize));
}
