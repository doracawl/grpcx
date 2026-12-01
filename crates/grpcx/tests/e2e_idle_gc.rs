//! Passive idle GC: `max_connection_idle` reaps quiet
//! connections; a connection that keeps sending, or whose
//! call is still inside a slow handler, is never reaped.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use grpcx::{ConnectedChannel, Metadata, Method, RpcError, RpcKind, Server, Service};

const SERVER_NAME: &str = "loopback.example";

struct SleepEcho(Duration);

impl Service for SleepEcho {
    fn name(&self) -> &str {
        "test.v1.SlowEcho"
    }
    fn dispatch(
        &self,
        _method: &str,
        _metadata: &Metadata,
        request: &[u8],
    ) -> Result<(Vec<u8>, Metadata), RpcError> {
        std::thread::sleep(self.0);
        Ok((request.to_vec(), Metadata::default()))
    }
}

fn method() -> Method {
    Method {
        service: "test.v1.SlowEcho".to_string(),
        method: "Echo".to_string(),
        kind: RpcKind::Unary,
    }
}

fn echo(conn: &mut ConnectedChannel, payload: &[u8]) -> Result<Vec<u8>, RpcError> {
    conn.call_unary(&method(), &Metadata::default(), payload)
        .map(|(r, _)| r)
}

/// A call that cannot hang on a reaped peer.
fn bounded_echo(conn: &mut ConnectedChannel, payload: &[u8]) -> Result<Vec<u8>, RpcError> {
    let meta = Metadata {
        headers: vec![grpcx::GrpcTimeout::from_duration(Duration::from_millis(500)).to_header()],
    };
    conn.call_unary(&method(), &meta, payload).map(|(r, _)| r)
}

struct Running {
    addr: String,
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

fn h2c_server(handler: Duration, idle: Duration) -> Running {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap().to_string();
    drop(probe);
    let stop = Arc::new(AtomicBool::new(false));
    let (server_addr, server_stop) = (addr.clone(), stop.clone());
    let thread = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(SleepEcho(handler)));
        server.set_max_connection_idle(Some(idle));
        server.listen_h2c_until(&server_addr, &server_stop).unwrap();
    });
    Running {
        addr,
        stop,
        thread: Some(thread),
    }
}

fn h2c_connect(addr: &str) -> ConnectedChannel {
    for _ in 0..200 {
        if let Ok(c) = ConnectedChannel::connect_h2c(addr, addr) {
            return c;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("h2c server at {addr} never accepted");
}

fn h3_server(handler: Duration, idle: Duration) -> (Running, grpcx_crypto::TlsConfig) {
    let params = rcgen::CertificateParams::new(vec![SERVER_NAME.to_string()]).unwrap();
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let (cert_der, key_der) = (cert.der().to_vec(), kp.serialize_der());
    let mut server_cfg = grpcx_crypto::TlsConfig::server(&[&cert_der], &key_der).unwrap();
    server_cfg.set_alpn(&[grpcx::ALPN_H3.as_bytes()]);
    let mut client_cfg = grpcx_crypto::TlsConfig::client();
    client_cfg.add_root_cert(&cert_der).unwrap();
    client_cfg.set_alpn(&[grpcx::ALPN_H3.as_bytes()]);

    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap().to_string();
    drop(probe);
    let stop = Arc::new(AtomicBool::new(false));
    let (server_addr, server_stop) = (addr.clone(), stop.clone());
    let thread = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(SleepEcho(handler)));
        server.set_max_connection_idle(Some(idle));
        server
            .listen_h3_until(&server_addr, &server_cfg, &server_stop)
            .unwrap();
    });
    let running = Running {
        addr,
        stop,
        thread: Some(thread),
    };
    (running, client_cfg)
}

/// Connect and make the first call; UDP gives no sign the
/// server has bound, so retry the pair on a fresh conn.
fn h3_connect_and_call(addr: &str, cfg: &grpcx_crypto::TlsConfig) -> ConnectedChannel {
    for _ in 0..200 {
        let attempt = ConnectedChannel::connect_h3(addr, cfg, SERVER_NAME)
            .and_then(|mut c| echo(&mut c, b"one").map(|_| c));
        if let Ok(c) = attempt {
            return c;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("h3 server at {addr} never answered");
}

#[test]
fn idle_conn_is_reaped_when_gc_enabled_h2c() {
    let srv = h2c_server(Duration::from_millis(5), Duration::from_millis(100));
    let mut conn = h2c_connect(&srv.addr);
    assert_eq!(echo(&mut conn, b"one").expect("first call"), b"one");

    std::thread::sleep(Duration::from_millis(600));
    assert!(
        bounded_echo(&mut conn, b"two").is_err(),
        "reaped connection must not serve another call"
    );

    // a fresh connection works: the server itself lives
    let mut conn2 = h2c_connect(&srv.addr);
    assert_eq!(echo(&mut conn2, b"three").expect("fresh conn"), b"three");
}

/// Calls 50 ms apart against a 1 s budget: the margin is
/// wide so a stalled CI scheduler cannot fake idleness.
#[test]
fn active_conn_survives_gc_budget_h2c() {
    let srv = h2c_server(Duration::from_millis(5), Duration::from_secs(1));
    let mut conn = h2c_connect(&srv.addr);
    for i in 0..6 {
        let payload = format!("tick-{i}");
        let r = echo(&mut conn, payload.as_bytes()).expect("active conn must survive");
        assert_eq!(r, payload.as_bytes());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A handler slower than the budget: the client sends
/// nothing while its call runs, yet the connection is busy,
/// not idle, and must take the next call.
#[test]
fn conn_with_a_slow_call_survives_gc_budget_h2c() {
    let srv = h2c_server(Duration::from_millis(300), Duration::from_millis(150));
    let mut conn = h2c_connect(&srv.addr);
    for i in 0..3 {
        let payload = format!("slow-{i}");
        let r = echo(&mut conn, payload.as_bytes()).expect("busy conn must not be reaped");
        assert_eq!(r, payload.as_bytes());
    }
}

#[test]
fn idle_conn_is_reaped_when_gc_enabled_h3() {
    let (srv, cfg) = h3_server(Duration::from_millis(5), Duration::from_millis(100));
    let mut conn = h3_connect_and_call(&srv.addr, &cfg);
    std::thread::sleep(Duration::from_millis(600));
    assert!(
        bounded_echo(&mut conn, b"two").is_err(),
        "reaped h3 session must not serve another call"
    );
}

#[test]
fn conn_with_a_slow_call_survives_gc_budget_h3() {
    let (srv, cfg) = h3_server(Duration::from_millis(300), Duration::from_millis(150));
    let mut conn = h3_connect_and_call(&srv.addr, &cfg);
    for i in 0..2 {
        let payload = format!("slow-{i}");
        let r = echo(&mut conn, payload.as_bytes()).expect("busy h3 conn must not be reaped");
        assert_eq!(r, payload.as_bytes());
    }
}
