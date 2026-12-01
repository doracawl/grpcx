//! Frames other than DATA on a request stream with a body cap: a
//! reserved frame streams through, and a HEADERS frame past the cap
//! resets only its own stream.

mod request_pair;

use request_pair::Pair;

/// A frame type and a 4-byte length, as varints (RFC 9000 §16).
fn frame_head(ty: u8, len: u32) -> Vec<u8> {
    let mut v = vec![ty];
    v.extend_from_slice(&(len | 0x8000_0000).to_be_bytes());
    v
}

/// A reserved-type frame far larger than the body cap streams
/// through like DATA instead of waiting whole, and the request
/// carries on after it.
#[test]
fn a_large_reserved_frame_is_skipped_as_it_arrives() {
    let mut p = Pair::new();
    let (req, srv) = p.capped_request(4096);
    // 0x21 is a reserved type (0x1f * N + 0x21, RFC 9114 §7.2.8)
    let mut bytes = frame_head(0x21, 1 << 20);
    bytes.extend(vec![9u8; 1 << 20]);
    let held = p.write_raw(&req, &srv, &bytes).unwrap();
    assert!(held <= 4096 + 16, "the server held {held} unparsed bytes");
    p.client.write_data(&req, b"after").unwrap();
    for _ in 0..16 {
        p.cycle();
    }
    let mut got = Vec::new();
    p.server.read_data(&srv, &mut got).unwrap();
    assert_eq!(got, b"after");
}

/// A HEADERS frame (here trailers, the body still empty) declaring
/// more than the body cap resets its stream from its header, before
/// the server buffers it; another request on the connection goes on.
#[test]
fn a_headers_frame_past_the_cap_resets_its_stream() {
    let mut p = Pair::new();
    let (req, srv) = p.capped_request(4096);
    let mut bytes = frame_head(0x01, 1 << 20);
    bytes.extend(vec![0u8; 1 << 20]);
    // the client writes what its window takes; the server refuses
    // the frame from its header
    let _ = p
        .client
        .write_stream_raw(req.stream_id(), &bytes, false)
        .unwrap();
    for _ in 0..32 {
        p.cycle();
    }
    assert!(!p.server.request_exists(&srv), "the server kept the stream");
    assert!(!p.client.request_exists(&req), "the client saw no reset");
    let (req2, srv2) = p.capped_request(4096);
    p.client.write_data(&req2, b"still open").unwrap();
    for _ in 0..16 {
        p.cycle();
    }
    let mut got = Vec::new();
    p.server.read_data(&srv2, &mut got).unwrap();
    assert_eq!(got, b"still open");
}
