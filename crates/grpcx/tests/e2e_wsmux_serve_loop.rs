//! The TCP serve loop with a ws-mux connection seen from a raw
//! client on the wire: a peer that reads slowly stays connected
//! while it reads, and a message past the size limit gets a Close
//! frame with 1009 before the connection ends.

#![cfg(all(feature = "transport-h3", feature = "transport-ws-mux"))]

mod streaming_common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use grpcx::Metadata;
use streaming_common::plain::PLAIN;
use streaming_common::wait::settle;
use streaming_common::{Fixture, Kind, SERVICE};

/// A ws-mux client past an upgrade without windows.
fn raw_client(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    let hs = grpcx_ws::Handshake {
        request_key: "dGhlIHNhbXBsZSBub25jZQ==".into(),
        ..grpcx_ws::Handshake::default()
    };
    let req = grpcx_ws::perform_client_handshake_request(addr, "/grpcx-ws-mux", &hs);
    s.write_all(req.as_bytes()).unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    s
}

/// One masked WebSocket frame carrying one mux frame.
fn mux(sid: u32, ty: u8, end: bool, payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    grpcx_ws::encode_frame(
        &grpcx_ws::Frame {
            fin: true,
            opcode: grpcx_ws::Opcode::Binary,
            mask: Some([1, 2, 3, 4]),
            payload: grpcx::encode_mux_frame(sid, ty, end, payload),
            ..grpcx_ws::Frame::default()
        },
        &mut wire,
    );
    wire
}

fn headers(sid: u32, service: &str, method: &str) -> Vec<u8> {
    let h = grpcx::encode_request_headers(service, method, "loopback", &Metadata::default());
    mux(
        sid,
        grpcx::MUX_HEADERS,
        false,
        &grpcx::encode_header_list(&h),
    )
}

/// A peer that takes a plain call's large answers slowly, but
/// without pause, stays connected however long the send backlog
/// stays above its limit: what the socket takes while the server
/// is parked counts as progress.
///
/// The server sees the reader only through its socket, and a
/// receiver with a large buffer reopens its window in bursts: on
/// macOS loopback the buffer grows past 1 MiB and the sender waits
/// until a few hundred KiB were read, which at the pace below takes
/// over 100 ms, and several times that when the sleeps overrun on a
/// loaded box. The stall limit leaves room for that and the reading
/// still takes more than twice as long.
#[test]
fn a_slow_reader_of_large_plain_answers_stays_connected() {
    let stall = Duration::from_secs(2);
    let f = Fixture::start_with(Kind::WsMux, |s| s.set_max_send_stall(stall));
    let _warm = f.connect(None);
    let mut s = raw_client(&f.addr);
    let (calls, size) = (4u32, 3usize << 20);
    let mut wire = Vec::new();
    for i in 0..calls {
        let req = size.to_string().into_bytes();
        let mut body = vec![0u8];
        body.extend_from_slice(&(req.len() as u32).to_be_bytes());
        body.extend_from_slice(&req);
        wire.extend(headers(2 * i + 1, PLAIN, "Big"));
        wire.extend(mux(2 * i + 1, grpcx::MUX_DATA, true, &body));
    }
    s.write_all(&wire).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    // at most 64 KiB per 25 ms, 2.5 MiB/s: the 12 MiB take at
    // least 4.8 s to arrive
    let mut buf = vec![0u8; 64 * 1024];
    let (mut got, t0) = (0usize, Instant::now());
    while got < calls as usize * size {
        match s.read(&mut buf) {
            Ok(0) => panic!("closed after {got} bytes, {:?}", t0.elapsed()),
            Ok(n) => got += n,
            Err(e) => panic!("{e} after {got} bytes, {:?}", t0.elapsed()),
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(t0.elapsed() > 2 * stall, "{:?}", t0.elapsed());
}

/// The server's frames from `bytes`: their opcodes and, for a
/// Close, its code.
fn frames(mut bytes: &[u8]) -> Vec<(grpcx_ws::Opcode, Option<u16>)> {
    let mut v = Vec::new();
    while let Ok((f, used)) = grpcx_ws::decode_frame(bytes) {
        let code = (f.opcode == grpcx_ws::Opcode::Close)
            .then(|| grpcx_ws::decode_close_payload(&f.payload).unwrap().0)
            .flatten()
            .map(|c| c.to_u16());
        v.push((f.opcode, code));
        bytes = &bytes[used..];
    }
    v
}

/// A frame past the size limit, sent while the server still has a
/// full backlog for the peer and followed by more of its payload:
/// the peer reads everything queued before, then the Close with
/// 1009 as the last frame, then the end of the stream.
#[test]
fn an_oversized_message_is_answered_with_a_close_on_the_wire() {
    let f = Fixture::start(Kind::WsMux);
    let _warm = f.connect(None);
    let mut s = raw_client(&f.addr);
    s.write_all(&headers(1, SERVICE, "Flood")).unwrap();
    // the server's backlog for this peer fills and it parks
    settle(Duration::from_millis(500), Duration::from_secs(20), || {
        f.state.flood_sent.load(Ordering::Relaxed)
    });
    let mut w = s.try_clone().unwrap();
    w.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let writer = std::thread::spawn(move || {
        // FIN + binary, masked, 64-bit length of 64 MiB, mask key
        let mut head = vec![0x82u8, 0xFF];
        head.extend_from_slice(&(64u64 << 20).to_be_bytes());
        head.extend_from_slice(&[1, 2, 3, 4]);
        if w.write_all(&head).is_err() {
            return;
        }
        let chunk = vec![0u8; 64 * 1024];
        for _ in 0..32 {
            if w.write_all(&chunk).is_err() {
                return;
            }
        }
    });
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut wire = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    let end = loop {
        match s.read(&mut buf) {
            Ok(0) => break "eof".to_string(),
            Ok(n) => wire.extend_from_slice(&buf[..n]),
            Err(e) => break e.to_string(),
        }
    };
    writer.join().unwrap();
    let got = frames(&wire);
    let close = got
        .iter()
        .position(|(op, _)| *op == grpcx_ws::Opcode::Close);
    let Some(i) = close else {
        panic!("no Close in {} frames, then {end}", got.len());
    };
    assert_eq!(got[i].1, Some(1009));
    assert_eq!(i + 1, got.len(), "frames after the Close");
    assert_eq!(end, "eof");
}
