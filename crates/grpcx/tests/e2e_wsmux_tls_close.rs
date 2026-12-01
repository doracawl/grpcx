//! A ws-mux server over TLS that closes a link ends the TLS session
//! with `close_notify` after its Close frame, so the peer can tell
//! the end from a cut connection.

#![cfg(all(feature = "transport-ws-mux", feature = "transport-h2-tls"))]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use grpcx::Server;
use grpcx_crypto::{ClientHandshake, TlsConfig, TlsConnection};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};

const SERVER_NAME: &str = "loopback.example";
const ALPN: &[u8] = b"grpcx-ws-mux";

/// A TLS client session over a blocking socket.
struct Client {
    sock: TcpStream,
    tls: TlsConnection,
    /// Plaintext read and not yet taken.
    plain: Vec<u8>,
}

impl Client {
    fn connect(addr: &str, cfg: &TlsConfig) -> Self {
        let mut sock = (0..200)
            .find_map(|_| {
                TcpStream::connect(addr)
                    .inspect_err(|_| std::thread::sleep(Duration::from_millis(10)))
                    .ok()
            })
            .expect("the server never came up");
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut hs = ClientHandshake::new(cfg, SERVER_NAME).unwrap();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            sock.write_all(&hs.take_handshake_bytes()).unwrap();
            if hs.is_complete() {
                break;
            }
            let n = sock.read(&mut buf).unwrap();
            assert!(n > 0, "closed during the handshake");
            hs.process_handshake_bytes(&buf[..n]).unwrap();
        }
        let mut tls = hs.into_connection().unwrap();
        let plain = tls.decrypt_app_data(&[]).unwrap();
        Client { sock, tls, plain }
    }

    fn send(&mut self, plain: &[u8]) {
        let wire = self.tls.encrypt_app_data(plain).unwrap();
        self.sock.write_all(&wire).unwrap();
    }

    /// Read one chunk; `false` at the end of the stream.
    fn read(&mut self) -> bool {
        let mut buf = vec![0u8; 1 << 16];
        let n = self.sock.read(&mut buf).unwrap();
        let plain = self.tls.decrypt_app_data(&buf[..n]).unwrap();
        self.plain.extend_from_slice(&plain);
        n > 0
    }
}

fn configs() -> (TlsConfig, TlsConfig) {
    let params = CertificateParams::new(vec![SERVER_NAME.to_string()]).unwrap();
    let kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let der = params.self_signed(&kp).unwrap().der().to_vec();
    let mut server = TlsConfig::server(&[&der], &kp.serialize_der()).unwrap();
    server.set_alpn(&[ALPN]);
    let mut client = TlsConfig::client();
    client.add_root_cert(&der).unwrap();
    client.set_alpn(&[ALPN]);
    (client, server)
}

#[test]
fn a_closed_link_ends_its_tls_session_with_close_notify() {
    let (client_cfg, server_cfg) = configs();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap().to_string();
    drop(probe);
    let stop = Arc::new(AtomicBool::new(false));
    let (a, st) = (addr.clone(), Arc::clone(&stop));
    let server = std::thread::spawn(move || {
        Server::new()
            .listen_ws_mux_tls_until(&a, &server_cfg, &st)
            .unwrap();
    });

    let mut c = Client::connect(&addr, &client_cfg);
    let hs = grpcx_ws::Handshake {
        request_key: "dGhlIHNhbXBsZSBub25jZQ==".into(),
        ..grpcx_ws::Handshake::default()
    };
    c.send(grpcx_ws::perform_client_handshake_request(&addr, "/grpcx-ws-mux", &hs).as_bytes());
    while !c.plain.windows(4).any(|w| w == b"\r\n\r\n") {
        assert!(c.read(), "closed before the upgrade answer");
    }
    let at = c.plain.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    c.plain.drain(..at);
    // FIN + binary, masked, 64-bit length of 64 MiB, mask key: past
    // the size limit, so the server closes the link with 1009
    let mut head = vec![0x82u8, 0xFF];
    head.extend_from_slice(&(64u64 << 20).to_be_bytes());
    head.extend_from_slice(&[1, 2, 3, 4]);
    c.send(&head);
    while c.read() {}

    let (frame, _) = grpcx_ws::decode_frame(&c.plain).unwrap();
    assert_eq!(frame.opcode, grpcx_ws::Opcode::Close);
    let (code, _) = grpcx_ws::decode_close_payload(&frame.payload).unwrap();
    assert_eq!(code.map(|c| c.to_u16()), Some(1009));
    assert!(
        c.tls.peer_closed(),
        "the session ended without close_notify"
    );

    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
}
