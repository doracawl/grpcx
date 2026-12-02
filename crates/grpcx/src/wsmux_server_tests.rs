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
            peer: crate::Peer::default(),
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
pub(super) fn unwindowed() -> WsMuxServerConn {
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

/// HEADERS on the reserved stream id 0 breaks the link (the mux
/// frame decoder refuses it) instead of drawing an RST.
#[test]
fn headers_on_stream_zero_break_the_link() {
    let mut conn = unwindowed();
    assert!(conn.pump(Some(&headers(0))).is_err());
}

/// The upgrade's Origin and X-Forwarded-For reach the calls of the
/// connection; header names match in any case.
#[test]
fn the_upgrade_tells_where_the_connection_comes_from() {
    let rt = grpcx_rt::Runtime::new(1).unwrap();
    let mut conn = Server::new().accept_ws_mux();
    crate::transport_common::TcpServeConn::attach(
        &mut conn,
        ConnCtx {
            rt: rt.handle(),
            wake: Arc::new(grpcx_rt::Notify::new()),
            peer: crate::Peer::default(),
        },
    );
    let (key, _) = derive_ws_entropy("test");
    let hs = grpcx_ws::Handshake {
        request_key: key,
        ..grpcx_ws::Handshake::default()
    };
    let req = grpcx_ws::perform_client_handshake_request("test", "/grpcx-ws-mux", &hs);
    let extra = "ORIGIN: https://app.example\r\nx-forwarded-for: 203.0.113.7, 10.0.0.1\r\n\r\n";
    let req = req.strip_suffix("\r\n").unwrap().to_string() + extra;
    conn.pump(Some(req.as_bytes())).unwrap();
    let peer = &conn.cx.as_ref().unwrap().peer;
    assert_eq!(peer.origin.as_deref(), Some("https://app.example"));
    assert_eq!(peer.forwarded_for.as_deref(), Some("203.0.113.7, 10.0.0.1"));
}

/// Repeated X-Forwarded-For lines reach the call joined in order,
/// so a proxy that adds its own line keeps its entry last.
#[test]
fn repeated_forwarded_for_lines_are_joined_in_order() {
    let head = b"GET / HTTP/1.1\r\nX-Forwarded-For: 1.2.3.4\r\nHost: a\r\n\
x-forwarded-for: 198.51.100.9, 203.0.113.7\r\n\r\n";
    assert_eq!(
        super::inbound::header(head, "x-forwarded-for").as_deref(),
        Some("1.2.3.4, 198.51.100.9, 203.0.113.7")
    );
    assert_eq!(super::inbound::header(head, "origin"), None);
}

/// A server whose services all stream takes WebSocket messages only
/// up to the largest of their caps.
#[test]
fn a_streaming_only_server_caps_websocket_messages_at_its_services_caps() {
    struct Small;
    impl crate::StreamingService for Small {
        fn name(&self) -> &str {
            "test.v1.Small"
        }
        fn call(
            &self,
            _: &str,
            _: &Metadata,
            _: crate::StreamTx,
            _: crate::StreamRx,
        ) -> crate::CallFuture {
            alloc::boxed::Box::pin(async { Ok(Metadata::default()) })
        }
        fn max_message(&self) -> usize {
            1000
        }
    }
    let mut server = Server::new();
    assert_eq!(server.largest_message(), MAX_MESSAGE);
    server.register_streaming(alloc::boxed::Box::new(Small));
    assert_eq!(server.largest_message(), 1000);
    assert_eq!(server.accept_ws_mux().max_ws, 1016);
}
