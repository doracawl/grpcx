//! A client and a server h3 connection over in-memory QUIC, for
//! the request-stream tests.

#![allow(dead_code)]

use grpcx_crypto::TlsConfig;
use grpcx_h3::{Connection as H3Connection, Header, RequestStream, Settings};
use grpcx_quic::{QuicConnection, TransportParams};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};

pub const SERVER_NAME: &str = "loopback.example";
pub const WINDOW: u64 = 64 * 1024;

pub fn h(name: &[u8], value: &[u8]) -> Header {
    Header {
        name: name.to_vec(),
        value: value.to_vec(),
    }
}

pub struct Pair {
    pub client: H3Connection,
    pub server: H3Connection,
    pub to_s: Vec<Vec<u8>>,
    pub to_c: Vec<Vec<u8>>,
}

impl Pair {
    pub fn new() -> Self {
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

    pub fn cycle(&mut self) {
        self.try_cycle().unwrap();
    }

    /// One round trip; `Err`: the server refused what it got.
    pub fn try_cycle(&mut self) -> Result<(), grpcx_h3::Error> {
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
    pub fn capped_request(&mut self, cap: usize) -> (RequestStream, RequestStream) {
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
    pub fn write_raw(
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
