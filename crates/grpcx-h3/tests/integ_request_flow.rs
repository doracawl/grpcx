//! Request-stream backpressure: a server that stops reading a
//! request body with a body cap set stops the client within the
//! stream's QUIC window, the client's send capacity reaches
//! zero, and reading the body lets the rest through.

use grpcx_crypto::TlsConfig;
use grpcx_h3::{Connection as H3Connection, Header, RequestStream, Settings};
use grpcx_quic::{QuicConnection, TransportParams};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};

const SERVER_NAME: &str = "loopback.example";
const WINDOW: u64 = 64 * 1024;

fn h(name: &[u8], value: &[u8]) -> Header {
    Header {
        name: name.to_vec(),
        value: value.to_vec(),
    }
}

struct Pair {
    client: H3Connection,
    server: H3Connection,
    to_s: Vec<Vec<u8>>,
    to_c: Vec<Vec<u8>>,
}

impl Pair {
    fn new() -> Self {
        let params = CertificateParams::new(vec![SERVER_NAME.to_string()]).unwrap();
        let kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let (cert_der, key_der) = (cert.der().to_vec(), kp.serialize_der());
        let mut server_cfg = TlsConfig::server(&[&cert_der], &key_der).unwrap();
        server_cfg.set_alpn(&[b"h3"]);
        let mut client_cfg = TlsConfig::client();
        client_cfg.add_root_cert(&cert_der).unwrap();
        client_cfg.set_alpn(&[b"h3"]);
        let tp = TransportParams::with_windows(WINDOW, 16 * WINDOW).encode();
        let cq = QuicConnection::new_client(&client_cfg, SERVER_NAME, tp.clone()).unwrap();
        let sq = QuicConnection::new_server(&server_cfg, tp).unwrap();
        let mut p = Pair {
            client: H3Connection::new_client(cq, Settings::default()).unwrap(),
            server: H3Connection::new_server(sq, Settings::default()).unwrap(),
            to_s: Vec::new(),
            to_c: Vec::new(),
        };
        for _ in 0..64 {
            p.cycle();
        }
        assert!(p.client.is_ready() && p.server.is_ready());
        p
    }

    fn cycle(&mut self) {
        self.try_cycle().unwrap();
    }

    /// One round trip; `Err`: the server refused what it got.
    fn try_cycle(&mut self) -> Result<(), grpcx_h3::Error> {
        let mut a = Vec::new();
        for dg in self.to_c.drain(..) {
            a.extend(self.client.pump(Some(&dg)).unwrap());
        }
        a.extend(self.client.pump(None).unwrap());
        let mut b = Vec::new();
        for dg in self.to_s.drain(..) {
            b.extend(self.server.pump(Some(&dg))?);
        }
        b.extend(self.server.pump(None)?);
        self.to_s = a;
        self.to_c = b;
        Ok(())
    }

    /// A request the server accepted, with a body cap of `cap`.
    fn capped_request(&mut self, cap: usize) -> (RequestStream, RequestStream) {
        let req = self
            .client
            .send_request(&[
                h(b":method", b"POST"),
                h(b":scheme", b"https"),
                h(b":path", b"/svc/Method"),
                h(b":authority", b"loopback.example"),
            ])
            .unwrap();
        for _ in 0..16 {
            self.cycle();
            if let Some(srv) = self.server.accept_request().unwrap() {
                self.server.set_request_body_cap(&srv, cap);
                return (req, srv);
            }
        }
        panic!("request not accepted");
    }

    /// Write `bytes` on the client's side of `req` as its send
    /// buffer takes them, cycling meanwhile, and return the most
    /// bytes the server held unparsed for `srv`; stops at the
    /// first server error.
    fn write_raw(
        &mut self,
        req: &RequestStream,
        srv: &RequestStream,
        bytes: &[u8],
    ) -> Result<usize, grpcx_h3::Error> {
        let (mut off, mut max_unparsed) = (0, 0);
        for _ in 0..2000 {
            if off < bytes.len() {
                off += self
                    .client
                    .write_stream_raw(req.stream_id(), &bytes[off..], false)
                    .unwrap();
            }
            self.try_cycle()?;
            max_unparsed = max_unparsed.max(self.server.unparsed_request_bytes(srv));
            if off == bytes.len() && self.to_s.is_empty() && self.to_c.is_empty() {
                break;
            }
        }
        assert_eq!(off, bytes.len(), "the client could not write it all");
        Ok(max_unparsed)
    }
}

#[test]
fn a_capped_body_stops_the_sender_until_it_is_read() {
    let mut p = Pair::new();
    let req = p
        .client
        .send_request(&[
            h(b":method", b"POST"),
            h(b":scheme", b"https"),
            h(b":path", b"/svc/Method"),
            h(b":authority", b"loopback.example"),
        ])
        .unwrap();
    let mut srv = None;
    for _ in 0..16 {
        p.cycle();
        if let Some(rs) = p.server.accept_request().unwrap() {
            srv = Some(rs);
            break;
        }
    }
    let srv = srv.expect("request accepted");
    p.server.set_request_body_cap(&srv, 4096);
    assert!(p.server.peek_headers(&srv).is_some());
    assert!(
        p.server.peek_headers(&srv).is_some(),
        "peek leaves the headers"
    );

    let chunk = vec![7u8; 8192];
    let mut sent = 0usize;
    for _ in 0..400 {
        while p.client.request_send_capacity(&req) > 0 && sent < 1 << 20 {
            sent += p.client.write_data(&req, &chunk).unwrap();
        }
        p.cycle();
    }
    let (held, _) = p.server.data_buffer_status(&srv);
    assert!(held as u64 <= WINDOW + 8192, "server holds {held}");
    assert_eq!(p.client.request_send_capacity(&req), 0);
    assert!(sent < 1 << 20, "the client was held back");

    let mut got = Vec::new();
    for _ in 0..400 {
        p.server.read_data(&srv, &mut got).unwrap();
        while p.client.request_send_capacity(&req) > 0 && sent < 1 << 20 {
            sent += p.client.write_data(&req, &chunk).unwrap();
        }
        p.cycle();
    }
    p.server.read_data(&srv, &mut got).unwrap();
    // each DATA frame adds a short header on the wire only
    assert!(sent >= 1 << 20);
    assert_eq!(got.len(), sent);
}

/// A body cap bounds what one read takes from QUIC, not only
/// whether it reads: the server never holds much more than the
/// cap, however much the peer's credit let it send meanwhile.
#[test]
fn a_body_cap_bounds_each_read() {
    let mut p = Pair::new();
    let req = p
        .client
        .send_request(&[
            h(b":method", b"POST"),
            h(b":scheme", b"https"),
            h(b":path", b"/svc/Method"),
            h(b":authority", b"loopback.example"),
        ])
        .unwrap();
    let mut srv = None;
    for _ in 0..16 {
        p.cycle();
        if let Some(rs) = p.server.accept_request().unwrap() {
            srv = Some(rs);
            break;
        }
    }
    let srv = srv.expect("request accepted");
    p.server.set_request_body_cap(&srv, 4096);
    let chunk = vec![7u8; 1024];
    let mut max_held = 0;
    for _ in 0..200 {
        while p.client.request_send_capacity(&req) > 0 {
            p.client.write_data(&req, &chunk).unwrap();
        }
        p.cycle();
        max_held = max_held.max(p.server.data_buffer_status(&srv).0);
    }
    assert!(max_held >= 4096, "the cap filled");
    // QUIC now holds the rest of the window; reading the body
    // must not pull all of it in
    let mut got = Vec::new();
    for _ in 0..20 {
        got.clear();
        p.server.read_data(&srv, &mut got).unwrap();
        p.cycle();
        max_held = max_held.max(p.server.data_buffer_status(&srv).0);
    }
    assert!(max_held <= 4096 + 1024, "server held {max_held} bytes");
}

/// A DATA frame far larger than the body cap does not wait whole
/// in the server's reassembly buffer: its payload counts against
/// the cap as it arrives, so the server stops reading QUIC and the
/// peer is held to about the cap plus one stream window.
#[test]
fn a_body_cap_bounds_a_large_data_frame() {
    let mut p = Pair::new();
    let req = p
        .client
        .send_request(&[
            h(b":method", b"POST"),
            h(b":scheme", b"https"),
            h(b":path", b"/svc/Method"),
            h(b":authority", b"loopback.example"),
        ])
        .unwrap();
    let mut srv = None;
    for _ in 0..16 {
        p.cycle();
        if let Some(rs) = p.server.accept_request().unwrap() {
            srv = Some(rs);
            break;
        }
    }
    let srv = srv.expect("request accepted");
    p.server.set_request_body_cap(&srv, 4096);
    // one DATA frame of 1 MiB
    p.client.write_data(&req, &vec![7u8; 1 << 20]).unwrap();
    let mut wire = 0usize;
    for _ in 0..400 {
        wire += p.to_s.iter().map(Vec::len).sum::<usize>();
        p.cycle();
    }
    let (held, _) = p.server.data_buffer_status(&srv);
    assert!(held >= 4096, "the body filled to the cap: {held}");
    assert!(
        wire < 4096 + 4 * WINDOW as usize,
        "the client sent {wire} bytes into a body nobody reads"
    );
}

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
