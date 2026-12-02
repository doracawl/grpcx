//! A raw ws-mux client that stops reading, for the tests of how
//! the server treats such peers.

use std::time::Duration;

use grpcx::Metadata;

/// A raw ws-mux client that opens `calls` Flood calls (on a
/// windowed link when `windowed`) and then never reads.
pub fn stuck_peer(addr: &str, calls: u32, windowed: bool) -> std::net::TcpStream {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    let hs = grpcx_ws::Handshake {
        request_key: "dGhlIHNhbXBsZSBub25jZQ==".into(),
        subprotocols: if windowed {
            vec![grpcx::WS_MUX_WINDOW_PROTOCOL.into()]
        } else {
            Vec::new()
        },
        ..grpcx_ws::Handshake::default()
    };
    let req = grpcx_ws::perform_client_handshake_request(addr, "/grpcx-ws-mux", &hs);
    s.write_all(req.as_bytes()).unwrap();
    // a server whose workers are all held never answers; fail
    // instead of hanging
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b)
            .expect("the server never answered the handshake");
        head.push(b[0]);
    }
    s.set_read_timeout(None).unwrap();
    let h =
        grpcx::encode_request_headers(super::SERVICE, "Flood", "loopback", &Metadata::default());
    for i in 0..calls {
        let f = grpcx::encode_mux_frame(
            2 * i + 1,
            grpcx::MUX_HEADERS,
            false,
            &grpcx::encode_header_list(&h),
        );
        let mut wire = Vec::new();
        grpcx_ws::encode_frame(
            &grpcx_ws::Frame {
                fin: true,
                rsv1: false,
                rsv2: false,
                rsv3: false,
                opcode: grpcx_ws::Opcode::Binary,
                mask: Some([1, 2, 3, 4]),
                payload: f,
            },
            &mut wire,
        );
        s.write_all(&wire).unwrap();
    }
    s
}
