//! gRPC over WebTransport end to end on loopback UDP: a
//! WebTransport client session (the same draft-02 shape a
//! browser speaks) sends tcp-mux records on one bidirectional
//! stream per call to `Server::listen_wt_until`.

use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use grpcx::{
    MUX_DATA, MUX_HEADERS, MessageFrame, Metadata, RpcError, Server, Service, WT_RPC_PATH,
    decode_all_frames, decode_header_list, decode_mux_frame, encode_frame, encode_header_list,
    encode_mux_frame, encode_request_headers,
};
use grpcx_crypto::TlsConfig;
use grpcx_h3::{Connection as H3, Settings};
use grpcx_quic::{QuicConnection, TransportParams};
use grpcx_wt::Session;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

struct Upper;

impl Service for Upper {
    fn name(&self) -> &str {
        "test.Upper"
    }
    fn dispatch(
        &self,
        _method: &str,
        _metadata: &Metadata,
        request: &[u8],
    ) -> Result<(Vec<u8>, Metadata), RpcError> {
        Ok((request.to_ascii_uppercase(), Metadata::default()))
    }
}

struct Client {
    h3: H3,
    session: Session,
    sock: UdpSocket,
    epoch: Instant,
}

fn pump(h3: &mut H3, sock: &UdpSocket, epoch: Instant) {
    let mut buf = [0u8; 65535];
    let now = || epoch.elapsed().as_micros() as u64;
    while let Ok(n) = sock.recv(&mut buf) {
        for d in h3.pump_at(Some(&buf[..n]), now()).expect("client pump") {
            sock.send(&d).expect("send");
        }
    }
    for d in h3.pump_at(None, now()).expect("client pump") {
        sock.send(&d).expect("send");
    }
    std::thread::sleep(Duration::from_millis(1));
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

    /// One unary call on its own WebTransport stream.
    fn call(&mut self, payload: &[u8]) -> Vec<u8> {
        let s = self.session.open_bi(&mut self.h3).unwrap().stream_id();
        let hdrs = encode_request_headers("test.Upper", "Shout", "localhost", &Metadata::default());
        let mut body = Vec::new();
        encode_frame(
            &MessageFrame {
                compressed: false,
                payload: payload.to_vec(),
            },
            &mut body,
        );
        let mut wire = Vec::new();
        for f in [
            encode_mux_frame(1, MUX_HEADERS, false, &encode_header_list(&hdrs)),
            encode_mux_frame(1, MUX_DATA, true, &body),
        ] {
            wire.extend_from_slice(&(f.len() as u32).to_be_bytes());
            wire.extend_from_slice(&f);
        }
        self.session
            .write_stream(&mut self.h3, s, &wire, true)
            .unwrap();
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            self.pump();
            let (_, fin) = self.session.read_stream(&mut self.h3, s, &mut got);
            if fin {
                break;
            }
            assert!(Instant::now() < deadline, "no answer on stream {s:?}");
        }
        self.session.close_stream(&mut self.h3, s);
        response_message(&got)
    }
}

/// The one gRPC message in a tcp-mux response.
fn response_message(mut rec: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut saw_headers = false;
    while rec.len() >= 4 {
        let n = u32::from_be_bytes(rec[..4].try_into().unwrap()) as usize;
        let (sid, ty, _end, payload) = decode_mux_frame(&rec[4..4 + n]).unwrap();
        assert_eq!(sid, 1);
        match ty & 0x0f {
            t if t == MUX_HEADERS => {
                saw_headers = true;
                decode_header_list(payload).unwrap();
            }
            t if t == MUX_DATA => data.extend_from_slice(payload),
            _ => {}
        }
        rec = &rec[4 + n..];
    }
    assert!(saw_headers);
    let frames = decode_all_frames(&data).unwrap();
    frames.into_iter().next().expect("one message").payload
}

fn configs() -> (TlsConfig, TlsConfig) {
    let params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let mut server_tls = TlsConfig::server(&[cert.der()], &kp.serialize_der()).unwrap();
    server_tls.set_alpn(&[b"h3"]);
    let mut client_tls = TlsConfig::client();
    client_tls.add_root_cert(cert.der()).unwrap();
    client_tls.set_alpn(&[b"h3"]);
    (server_tls, client_tls)
}

fn free_udp_addr() -> String {
    let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    probe.local_addr().unwrap().to_string()
}

#[test]
fn unary_calls_over_webtransport_streams() {
    let (server_tls, client_tls) = configs();
    let addr = free_udp_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let (server_stop, server_addr) = (stop.clone(), addr.clone());
    let server = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(Upper));
        server
            .listen_wt_until(&server_addr, &server_tls, &server_stop)
            .unwrap();
    });
    std::thread::sleep(Duration::from_millis(100));

    let mut c = Client::connect(&addr, &client_tls);
    for i in 0..300 {
        let msg = format!("call {i}");
        assert_eq!(c.call(msg.as_bytes()), msg.to_ascii_uppercase().as_bytes());
    }
    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
}

/// Counts the connections the server let in and that have not ended.
struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A client with a session that answers every keepalive but starts no
/// call is closed at its deadline; one that made a call stays.
#[test]
fn a_session_without_a_call_ends_at_its_deadline() {
    let (server_tls, client_tls) = configs();
    let addr = free_udp_addr();
    let live = Arc::new(AtomicUsize::new(0));
    let l2 = Arc::clone(&live);
    let mut server = Server::new();
    server.register(Box::new(Upper));
    server.set_first_call_within(Some(Duration::from_millis(800)));
    server.set_admit(move |_| {
        l2.fetch_add(1, Ordering::Relaxed);
        Some(Box::new(Live(Arc::clone(&l2))))
    });
    let stop = Arc::new(AtomicBool::new(false));
    let (a2, st2) = (addr.clone(), stop.clone());
    let thread = std::thread::spawn(move || server.listen_wt_until(&a2, &server_tls, &st2));
    std::thread::sleep(Duration::from_millis(100));
    let mut caller = Client::connect(&addr, &client_tls);
    assert_eq!(caller.call(b"a"), b"A");
    let mut silent = Client::connect(&addr, &client_tls);
    assert_eq!(live.load(Ordering::Relaxed), 2);
    let t0 = Instant::now();
    while live.load(Ordering::Relaxed) == 2 {
        assert!(t0.elapsed() < Duration::from_secs(4), "still open");
        caller.pump();
        silent.pump();
    }
    while t0.elapsed() < Duration::from_millis(1200) {
        caller.pump();
    }
    assert_eq!(caller.call(b"b"), b"B");
    assert_eq!(live.load(Ordering::Relaxed), 1);
    stop.store(true, Ordering::Relaxed);
    thread.join().unwrap().unwrap();
}
