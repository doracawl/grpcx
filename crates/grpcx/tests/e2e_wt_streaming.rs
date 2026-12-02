//! Streaming calls over WebTransport (the browser call shape:
//! tcp-mux records for mux stream 1 on one bidirectional stream
//! per call) against `Server::listen_wt_until`: replies arrive
//! while the request is still open, and a client that stops
//! reading one call stalls that call's handler within the
//! stream's QUIC window while another call keeps flowing.

#![cfg(all(feature = "transport-wt", feature = "transport-ws-mux"))]

mod streaming_common;

use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use grpcx::{
    MUX_DATA, MUX_HEADERS, Metadata, Server, WT_RPC_PATH, decode_mux_frame, encode_header_list,
    encode_mux_frame, encode_request_headers,
};
use grpcx_crypto::TlsConfig;
use grpcx_h3::{Connection as H3, Settings};
use grpcx_quic::{QuicConnection, StreamId, TransportParams};
use grpcx_wt::Session;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use streaming_common::wait::settle;
use streaming_common::{SERVICE, SvcState, TestSvc};

struct Client {
    h3: H3,
    session: Session,
    sock: UdpSocket,
    epoch: Instant,
}

fn pump(h3: &mut H3, sock: &UdpSocket, epoch: Instant) {
    let mut buf = [0u8; 65535];
    let now = epoch.elapsed().as_micros() as u64;
    while let Ok(n) = sock.recv(&mut buf) {
        for d in h3.pump_at(Some(&buf[..n]), now).unwrap() {
            let _ = sock.send(&d);
        }
    }
    for d in h3.pump_at(None, now).unwrap() {
        let _ = sock.send(&d);
    }
    std::thread::sleep(Duration::from_micros(500));
}

impl Client {
    fn pump(&mut self) {
        pump(&mut self.h3, &self.sock, self.epoch);
    }

    fn connect(addr: &str, tls: &TlsConfig) -> Client {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(addr).unwrap();
        sock.set_nonblocking(true).unwrap();
        let quic =
            QuicConnection::new_client(tls, "localhost", TransportParams::default().encode())
                .unwrap();
        let settings = Settings {
            enable_connect_protocol: true,
            h3_datagram: true,
            webtransport: true,
            ..Settings::default()
        };
        let mut h3 = H3::new_client(quic, settings).unwrap();
        let epoch = Instant::now();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !h3.peer_settings().is_some_and(|s| s.webtransport) {
            assert!(Instant::now() < deadline, "no server settings");
            pump(&mut h3, &sock, epoch);
        }
        let mut session = Session::open(&mut h3, b"localhost", WT_RPC_PATH.as_bytes()).unwrap();
        while !session.poll_open(&mut h3).unwrap() {
            assert!(Instant::now() < deadline, "session never opened");
            pump(&mut h3, &sock, epoch);
        }
        Client {
            h3,
            session,
            sock,
            epoch,
        }
    }

    fn open(&mut self, method: &str) -> StreamId {
        let s = self.session.open_bi(&mut self.h3).unwrap().stream_id();
        let hdrs = encode_request_headers(SERVICE, method, "localhost", &Metadata::default());
        let f = encode_mux_frame(1, MUX_HEADERS, false, &encode_header_list(&hdrs));
        self.write(s, &record(&f), false);
        s
    }

    fn write(&mut self, s: StreamId, bytes: &[u8], fin: bool) {
        self.session
            .write_stream(&mut self.h3, s, bytes, fin)
            .unwrap();
    }

    fn send_msg(&mut self, s: StreamId, msg: &[u8], end: bool) {
        let mut body = vec![0u8];
        body.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        body.extend_from_slice(msg);
        self.write(
            s,
            &record(&encode_mux_frame(1, MUX_DATA, end, &body)),
            false,
        );
    }

    /// Read the stream until `n` whole messages arrived.
    fn recv_msgs(&mut self, s: StreamId, raw: &mut Vec<u8>, n: usize) -> Vec<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            self.pump();
            self.session.read_stream(&mut self.h3, s, raw);
            let msgs = messages(raw);
            if msgs.len() >= n {
                return msgs;
            }
            assert!(
                Instant::now() < deadline,
                "only {} of {n} replies",
                msgs.len()
            );
        }
    }
}

fn record(frame: &[u8]) -> Vec<u8> {
    let mut r = (frame.len() as u32).to_be_bytes().to_vec();
    r.extend_from_slice(frame);
    r
}

/// The gRPC messages carried by the whole records in `raw`.
fn messages(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut data = Vec::new();
    let mut rest = raw;
    while rest.len() >= 4 {
        let n = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        if rest.len() < 4 + n {
            break;
        }
        let (_, ty, _, payload) = decode_mux_frame(&rest[4..4 + n]).unwrap();
        if ty == MUX_DATA {
            data.extend_from_slice(payload);
        }
        rest = &rest[4 + n..];
    }
    let mut out = Vec::new();
    let mut d = &data[..];
    while d.len() >= 5 {
        let n = u32::from_be_bytes(d[1..5].try_into().unwrap()) as usize;
        if d.len() < 5 + n {
            break;
        }
        out.push(d[5..5 + n].to_vec());
        d = &d[5 + n..];
    }
    out
}

#[test]
fn streaming_calls_over_webtransport() {
    let params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let mut server_tls = TlsConfig::server(&[cert.der()], &kp.serialize_der()).unwrap();
    server_tls.set_alpn(&[b"h3"]);
    let mut client_tls = TlsConfig::client();
    client_tls.add_root_cert(cert.der()).unwrap();
    client_tls.set_alpn(&[b"h3"]);
    let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let state = Arc::new(SvcState::default());
    let mut server = Server::new();
    server.register_streaming(Box::new(TestSvc(Arc::clone(&state))));
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, st2, a2) = (server.clone(), stop.clone(), addr.clone());
    let thread = std::thread::spawn(move || s2.listen_wt_until(&a2, &server_tls, &st2).unwrap());
    std::thread::sleep(Duration::from_millis(100));
    let mut c = Client::connect(&addr, &client_tls);

    // replies come back while the request side stays open
    let echo = c.open("Echo");
    let mut raw = Vec::new();
    for i in 0..50u32 {
        c.send_msg(echo, &i.to_be_bytes(), false);
        let got = c.recv_msgs(echo, &mut raw, i as usize + 1);
        assert_eq!(got[i as usize], i.to_be_bytes());
    }

    // a flood nobody reads stalls within the stream window
    let flood = c.open("Flood");
    let stalled = settle(Duration::from_millis(500), Duration::from_secs(20), || {
        c.pump();
        state.flood_sent.load(Ordering::Relaxed)
    });
    assert!(
        stalled > 0 && stalled <= 3 * 1024,
        "server queued {stalled} KiB"
    );
    for i in 50..60u32 {
        c.send_msg(echo, &i.to_be_bytes(), false);
        let got = c.recv_msgs(echo, &mut raw, i as usize + 1);
        assert_eq!(got[i as usize], i.to_be_bytes());
    }
    assert_eq!(state.flood_sent.load(Ordering::Relaxed), stalled);
    let mut fraw = Vec::new();
    c.recv_msgs(flood, &mut fraw, 100);
    let _ = flood;
    stop.store(true, Ordering::Relaxed);
    thread.join().unwrap();
}
