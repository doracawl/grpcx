//! Streaming calls on ws-mux over TLS 1.3 and over a resolved
//! address: a pinned certificate is trusted and nothing else is,
//! a service sees where a call came from, a service's message cap
//! fails a larger message, and a handler that holds off reading
//! still sees its peer leave.

#![cfg(feature = "transport-ws-mux-tls")]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use grpcx::{
    CallFuture, Metadata, Method, Peer, RpcError, RpcKind, Server, Status, StatusCode,
    StreamChannel, StreamRx, StreamTx, StreamingService,
};
use grpcx_crypto::TlsConfig;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

const NAME: &str = "relay.test";
const SERVICE: &str = "test.v1.Edge";
const CAP: usize = 1024;

#[derive(Default)]
struct Seen {
    peers: Mutex<Vec<Peer>>,
    closed: AtomicBool,
}

struct Edge(Arc<Seen>);

async fn echo(tx: StreamTx, rx: StreamRx) -> Result<Metadata, Status> {
    let gone = |_| Status {
        code: StatusCode::Cancelled,
        message: "gone".into(),
    };
    while let Some(m) = rx.recv().await.map_err(gone)? {
        tx.send(&m).await.map_err(gone)?;
    }
    Ok(Metadata::default())
}

impl StreamingService for Edge {
    fn name(&self) -> &str {
        SERVICE
    }

    fn call(&self, _: &str, _: &Metadata, _: StreamTx, _: StreamRx) -> CallFuture {
        unreachable!("the server starts calls through call_from")
    }

    fn call_from(
        &self,
        method: &str,
        _: &Metadata,
        peer: &Peer,
        tx: StreamTx,
        rx: StreamRx,
    ) -> CallFuture {
        self.0.peers.lock().unwrap().push(peer.clone());
        let seen = Arc::clone(&self.0);
        match method {
            // waits for the peer to leave without reading a message
            "Park" => Box::pin(async move {
                rx.closed().await;
                seen.closed.store(true, Ordering::Release);
                drop(tx);
                Ok(Metadata::default())
            }),
            _ => Box::pin(echo(tx, rx)),
        }
    }

    fn max_message(&self) -> usize {
        CAP
    }
}

fn method(name: &str) -> Method {
    Method {
        service: SERVICE.into(),
        method: name.into(),
        kind: RpcKind::BidirectionalStreaming,
    }
}

/// A self-signed certificate for `name`: (certificate PEM, key PEM).
fn mint(name: &str) -> (String, String) {
    let params = CertificateParams::new(vec![name.to_string()]).unwrap();
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    (cert.pem(), kp.serialize_pem())
}

struct Running {
    addr: SocketAddr,
    seen: Arc<Seen>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

/// A server on a fresh loopback port: over TLS with `pem` when
/// given, plain otherwise.
fn serve(pem: Option<&(String, String)>) -> Running {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let seen = Arc::new(Seen::default());
    let mut server = Server::new();
    server.register_streaming(Box::new(Edge(Arc::clone(&seen))));
    let stop = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stop);
    let tls = pem.map(|(c, k)| {
        let mut t = TlsConfig::server_from_pem(c.as_bytes(), k.as_bytes()).unwrap();
        t.set_alpn(&[b"http/1.1"]);
        t
    });
    let thread = std::thread::spawn(move || {
        let a = addr.to_string();
        match tls {
            Some(t) => server.listen_ws_mux_tls_until(&a, &t, &s).unwrap(),
            None => server.listen_ws_mux_until(&a, &s).unwrap(),
        }
    });
    Running {
        addr,
        seen,
        stop,
        thread: Some(thread),
    }
}

/// One echo round trip on a fresh call; the error when the
/// channel or the call failed.
fn echo_once(ch: &StreamChannel, m: &[u8]) -> Result<Vec<u8>, RpcError> {
    let (tx, rx) = ch.open(&method("Echo"), &Metadata::default())?;
    tx.blocking_send(m)?;
    let got = rx.blocking_recv()?;
    tx.close();
    Ok(got.unwrap_or_default())
}

fn connect_tls(at: &Running, roots: &str, name: &str) -> Result<StreamChannel, RpcError> {
    let cfg = TlsConfig::client_from_pem_roots(roots.as_bytes()).unwrap();
    for _ in 0..200 {
        match StreamChannel::connect_ws_mux_tls(at.addr, &cfg, name, name, None) {
            Err(RpcError::Transport("tcp: connect failed")) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            r => return r,
        }
    }
    panic!("no server at {}", at.addr);
}

#[test]
fn calls_stream_over_tls_to_a_pinned_certificate() {
    let pem = mint(NAME);
    let at = serve(Some(&pem));
    let ch = connect_tls(&at, &pem.0, NAME).unwrap();
    let (tx, rx) = ch.open(&method("Echo"), &Metadata::default()).unwrap();
    for i in 0..200u32 {
        tx.blocking_send(&i.to_be_bytes().repeat(32)).unwrap();
        assert_eq!(
            rx.blocking_recv().unwrap().unwrap(),
            i.to_be_bytes().repeat(32)
        );
    }
    tx.close();
    assert_eq!(rx.blocking_recv().unwrap(), None);
    let peers = at.seen.peers.lock().unwrap().clone();
    assert_eq!(peers.len(), 1);
    assert!(peers[0].addr.unwrap().ip().is_loopback(), "{peers:?}");
}

#[test]
fn a_certificate_not_pinned_or_for_another_name_is_refused() {
    let pem = mint(NAME);
    let at = serve(Some(&pem));
    let other = mint(NAME);
    for (roots, name) in [(&other.0, NAME), (&pem.0, "other.test")] {
        let r = connect_tls(&at, roots, name).and_then(|ch| echo_once(&ch, b"x"));
        assert!(r.is_err(), "{name}: {r:?}");
    }
    assert!(
        at.seen.peers.lock().unwrap().is_empty(),
        "no call reached the service"
    );
}

#[test]
fn the_system_roots_load() {
    let cfg = TlsConfig::client_with_system_roots();
    assert!(cfg.is_ok(), "{:?}", cfg.err());
}

#[test]
fn a_message_over_the_service_cap_fails_its_call_only() {
    let at = serve(None);
    let ch = (0..200)
        .find_map(|_| {
            let r = StreamChannel::connect_ws_mux_at(at.addr, "edge", "edge", None).ok();
            if r.is_none() {
                std::thread::sleep(Duration::from_millis(10));
            }
            r
        })
        .unwrap();
    // the server fails the call when the header arrives and resets its
    // stream (a ws-mux reset carries no status); the link stays up
    let r = echo_once(&ch, &[7; CAP + 1]);
    assert!(
        matches!(&r, Err(RpcError::Transport(m)) if m.contains("reset")),
        "{r:?}"
    );
    assert_eq!(echo_once(&ch, &[7; CAP]).unwrap(), vec![7; CAP]);
}

#[test]
fn a_handler_that_does_not_read_sees_its_peer_leave() {
    let at = serve(None);
    let ch = (0..200)
        .find_map(|_| {
            let r = StreamChannel::connect_ws_mux_at(at.addr, "edge", "edge", None).ok();
            if r.is_none() {
                std::thread::sleep(Duration::from_millis(10));
            }
            r
        })
        .unwrap();
    let (tx, rx) = ch.open(&method("Park"), &Metadata::default()).unwrap();
    tx.blocking_send(b"held").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(!at.seen.closed.load(Ordering::Acquire));
    drop(ch);
    drop((tx, rx));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !at.seen.closed.load(Ordering::Acquire) {
        assert!(
            std::time::Instant::now() < deadline,
            "the handler never saw the peer leave"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
