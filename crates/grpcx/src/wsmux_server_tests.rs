// Stream state a ws-mux server keeps for frames that arrive
// outside a call's life.

use super::super::{binary_frame, derive_ws_entropy};
use super::WsMuxServerConn;
use super::bodies::MAX_WAITING_BODY;
use crate::mux::{
    MUX_DATA, MUX_HEADERS, MUX_RST, WS_MUX_WINDOW_PROTOCOL, decode_mux_frame, encode_header_list,
    encode_mux_frame,
};
use crate::stream::ConnCtx;
use crate::stream::call::MAX_MESSAGE;
use crate::stream::mux_calls::{LINK_BUDGET, MAX_CALLS};
use crate::{Metadata, Server, encode_request_headers};
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// A server connection past a windowed upgrade, and the runtime
/// its calls run on.
fn windowed() -> (WsMuxServerConn, grpcx_rt::Runtime) {
    let rt = grpcx_rt::Runtime::new(1).unwrap();
    let mut conn = Server::new().accept_ws_mux();
    crate::transport_common::TcpServeConn::attach(
        &mut conn,
        ConnCtx {
            rt: rt.handle(),
            wake: Arc::new(grpcx_rt::Notify::new()),
        },
    );
    let (key, _) = derive_ws_entropy("test");
    let hs = grpcx_ws::Handshake {
        request_key: key,
        subprotocols: alloc::vec![WS_MUX_WINDOW_PROTOCOL.to_string()],
        ..grpcx_ws::Handshake::default()
    };
    let req = grpcx_ws::perform_client_handshake_request("test", "/grpcx-ws-mux", &hs);
    conn.pump(Some(req.as_bytes())).unwrap();
    assert!(conn.calls.windowed);
    (conn, rt)
}

fn frame(sid: u32, ty: u8, end: bool, payload: &[u8]) -> Vec<u8> {
    binary_frame(encode_mux_frame(sid, ty, end, payload), Some([1, 2, 3, 4]))
}

fn headers(sid: u32) -> Vec<u8> {
    let h = encode_request_headers("test.v1.Plain", "Count", "test", &Metadata::default());
    frame(sid, MUX_HEADERS, false, &encode_header_list(&h))
}

/// Mux frames of the server's output (unmasked WS frames).
fn mux_types(out: &[Vec<u8>]) -> Vec<(u32, u8)> {
    let mut v = Vec::new();
    for o in out {
        let (f, _) = grpcx_ws::decode_frame(o).unwrap();
        let (sid, ty, _, _) = decode_mux_frame(&f.payload).unwrap();
        v.push((sid, ty));
    }
    v
}

#[test]
fn data_for_a_stream_that_never_opened_breaks_a_windowed_link() {
    let (mut conn, _rt) = windowed();
    assert!(
        conn.pump(Some(&frame(1, MUX_DATA, false, &[0; 5])))
            .is_err()
    );
}

#[test]
fn streams_and_calls_stay_within_the_cap() {
    let (mut conn, _rt) = windowed();
    let server = Server::new();
    let mut rst = 0;
    for i in 0..(MAX_CALLS as u32 + 100) {
        let out = conn.pump(Some(&headers(2 * i + 1))).unwrap();
        rst += mux_types(&out)
            .iter()
            .filter(|(_, t)| *t == MUX_RST)
            .count();
        if i % 7 == 0 {
            conn.dispatch(&server).unwrap();
        }
    }
    conn.dispatch(&server).unwrap();
    assert_eq!(conn.open_streams(), MAX_CALLS);
    assert_eq!(rst, 100);
}

#[test]
fn frames_after_a_reset_create_no_stream() {
    let (mut conn, _rt) = windowed();
    conn.pump(Some(&headers(1))).unwrap();
    conn.pump(Some(&frame(1, MUX_RST, false, &[]))).unwrap();
    assert_eq!(conn.open_streams(), 0);
    conn.pump(Some(&frame(1, MUX_DATA, false, &[0; 5])))
        .unwrap();
    conn.pump(Some(&frame(1, MUX_DATA, true, &[]))).unwrap();
    assert_eq!(conn.open_streams(), 0);
}

/// A server connection past an upgrade without windows.
fn unwindowed() -> WsMuxServerConn {
    let mut conn = Server::new().accept_ws_mux();
    let (key, _) = derive_ws_entropy("test");
    let hs = grpcx_ws::Handshake {
        request_key: key,
        ..grpcx_ws::Handshake::default()
    };
    let req = grpcx_ws::perform_client_handshake_request("test", "/grpcx-ws-mux", &hs);
    conn.pump(Some(req.as_bytes())).unwrap();
    assert!(conn.is_ready() && !conn.calls.windowed);
    conn
}

/// Without windows, request bodies waiting for their END hold at
/// most the link budget together; a stream that would pass it is
/// answered and dropped.
#[test]
fn unwindowed_request_bodies_share_the_link_budget() {
    let mut conn = unwindowed();
    let chunk = alloc::vec![0u8; 64 * 1024];
    let mut answered = 0;
    for i in 0..40u32 {
        conn.pump(Some(&headers(2 * i + 1))).unwrap();
        for _ in 0..8 {
            let out = conn
                .pump(Some(&frame(2 * i + 1, MUX_DATA, false, &chunk)))
                .unwrap();
            answered += mux_types(&out)
                .iter()
                .filter(|(_, t)| *t == MUX_HEADERS)
                .count();
        }
    }
    let held = conn.held_bodies();
    assert!(held <= LINK_BUDGET, "streams hold {held} bytes");
    assert!(answered >= 1, "no stream was refused");
    assert_eq!(
        conn.calls
            .budget()
            .load(core::sync::atomic::Ordering::Relaxed),
        held
    );
}

/// A HEADERS that reuses an id gets RST, not silence the caller
/// would wait out to its deadline.
#[test]
fn headers_for_a_used_id_are_reset() {
    let mut conn = unwindowed();
    let server = Server::new();
    conn.pump(Some(&headers(1))).unwrap();
    conn.pump(Some(&frame(1, MUX_DATA, true, &[]))).unwrap();
    conn.dispatch(&server).unwrap();
    // the dispatched call's answer
    conn.pump(None).unwrap();
    let out = conn.pump(Some(&headers(1))).unwrap();
    assert_eq!(mux_types(&out), alloc::vec![(1, MUX_RST)]);
    assert_eq!(conn.open_streams(), 0);
}

/// Without windows a plain call's whole request body waits in the
/// server until its END; it holds at most what a plain call may
/// collect on any link, well below the link budget.
#[test]
fn an_unwindowed_plain_body_is_capped() {
    let mut conn = unwindowed();
    let chunk = alloc::vec![0u8; 64 * 1024];
    conn.pump(Some(&headers(1))).unwrap();
    let mut answer = Vec::new();
    for _ in 0..80 {
        let out = conn.pump(Some(&frame(1, MUX_DATA, false, &chunk))).unwrap();
        answer.extend(out);
        assert!(conn.held_bodies() <= MAX_WAITING_BODY);
    }
    let (f, _) = grpcx_ws::decode_frame(&answer[0]).unwrap();
    let (sid, ty, end, payload) = decode_mux_frame(&f.payload).unwrap();
    assert_eq!((sid, ty, end), (1, MUX_HEADERS, true));
    let meta = crate::mux::decode_header_list(payload).unwrap();
    assert!(
        meta.headers
            .iter()
            .any(|(k, v)| k == "grpc-status" && v.as_slice() == b"8"),
        "{meta:?}"
    );
    assert_eq!(conn.open_streams(), 0);
}

/// One request message of exactly the largest size, with its
/// prefix, waits whole for its END on a link without windows, as a
/// plain call on a windowed link collects it.
#[test]
fn an_unwindowed_body_holds_one_largest_message() {
    let mut conn = unwindowed();
    conn.pump(Some(&headers(1))).unwrap();
    let mut body = alloc::vec![0u8];
    body.extend_from_slice(&(MAX_MESSAGE as u32).to_be_bytes());
    body.resize(5 + MAX_MESSAGE, 0);
    let chunks: Vec<&[u8]> = body.chunks(64 * 1024).collect();
    for (i, c) in chunks.iter().enumerate() {
        let out = conn
            .pump(Some(&frame(1, MUX_DATA, i + 1 == chunks.len(), c)))
            .unwrap();
        assert!(
            out.is_empty(),
            "answered before its END: {:?}",
            mux_types(&out)
        );
    }
    assert_eq!(conn.open_streams(), 1);
    assert_eq!(conn.held_bodies(), 5 + MAX_MESSAGE);
}

/// The close frame among the server's output, as its code.
fn close_code(out: &[Vec<u8>]) -> Option<u16> {
    out.iter().find_map(|o| {
        let (f, _) = grpcx_ws::decode_frame(o).ok()?;
        if f.opcode != grpcx_ws::Opcode::Close {
            return None;
        }
        let (code, _) = grpcx_ws::decode_close_payload(&f.payload).ok()?;
        code.map(|c| c.to_u16())
    })
}

/// A WS frame header declaring more than any call accepts closes
/// the link with 1009 before its payload is buffered.
#[test]
fn an_oversized_ws_frame_closes_the_link() {
    let mut conn = unwindowed();
    // FIN + binary, masked, 64-bit length of 64 MiB, mask key
    let mut head = alloc::vec![0x82u8, 0xFF];
    head.extend_from_slice(&(64u64 << 20).to_be_bytes());
    head.extend_from_slice(&[1, 2, 3, 4]);
    let out = conn.pump(Some(&head)).unwrap();
    assert_eq!(close_code(&out), Some(1009));
    // after the Close the peer's bytes are dropped and nothing
    // more is sent or dispatched
    assert!(conn.closing());
    assert!(conn.pump(Some(&[0u8; 4096])).unwrap().is_empty());
    assert_eq!(conn.dispatch(&Server::new()).unwrap(), 0);
    assert!(conn.pump(None).unwrap().is_empty());
}

/// Continuation frames that together pass the limit close the link
/// too, each of them small enough on its own.
#[test]
fn an_oversized_fragmented_message_closes_the_link() {
    let mut conn = unwindowed();
    let piece = alloc::vec![0u8; 1 << 20];
    let mut out = Vec::new();
    for i in 0..8 {
        let mut wire = Vec::new();
        grpcx_ws::encode_frame(
            &grpcx_ws::Frame {
                fin: false,
                opcode: if i == 0 {
                    grpcx_ws::Opcode::Binary
                } else {
                    grpcx_ws::Opcode::Continuation
                },
                mask: Some([1, 2, 3, 4]),
                payload: piece.clone(),
                ..grpcx_ws::Frame::default()
            },
            &mut wire,
        );
        match conn.pump(Some(&wire)) {
            Ok(o) => out.extend(o),
            Err(_) => break,
        }
    }
    assert_eq!(close_code(&out), Some(1009));
}

/// HEADERS on the reserved stream id 0 breaks the link (the mux
/// frame decoder refuses it) instead of drawing an RST.
#[test]
fn headers_on_stream_zero_break_the_link() {
    let mut conn = unwindowed();
    assert!(conn.pump(Some(&headers(0))).is_err());
}

/// With liveness on, a connection still waiting for its upgrade
/// sends no probe, so it parks until the death check, not for 0.
#[test]
fn an_unready_link_waits_for_its_death_check() {
    use crate::transport_common::TcpServeConn;
    use core::time::Duration;
    let mut conn = Server::new().accept_ws_mux();
    conn.set_link_liveness(Duration::from_millis(10), Duration::from_secs(10));
    conn.pump(None).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    conn.pump(None).unwrap();
    assert!(!conn.is_ready());
    let wait = TcpServeConn::next_wait(&conn).unwrap();
    assert!(wait > Duration::from_secs(5), "parks for {wait:?}");
}
