//! Shared fixture for the streaming e2e tests: one streaming
//! test service, a server on a real socket (h3 or ws-mux), and a
//! `StreamChannel` connected to it.

#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use grpcx::{
    ALPN_H3, CallFuture, Liveness, Metadata, Method, RpcError, RpcKind, Server, Status, StatusCode,
    StreamChannel, StreamRx, StreamTx, StreamingService,
};
use grpcx_crypto::TlsConfig;
use grpcx_rt::Notify;
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};

pub const SERVICE: &str = "test.v1.Stream";
/// A plain (batch) service: answers with how many requests came,
/// or for `Big` with as many bytes as its request names.
pub const PLAIN: &str = "test.v1.Plain";

pub struct PlainSvc;

impl grpcx::Service for PlainSvc {
    fn name(&self) -> &str {
        PLAIN
    }

    fn dispatch(
        &self,
        _m: &str,
        _md: &Metadata,
        req: &[u8],
    ) -> Result<(Vec<u8>, Metadata), RpcError> {
        Ok((req.to_vec(), Metadata::default()))
    }

    fn dispatch_streaming(
        &self,
        m: &str,
        _md: &Metadata,
        requests: &[Vec<u8>],
    ) -> Result<(Vec<Vec<u8>>, Metadata), RpcError> {
        if m == "Big" {
            let n: usize = String::from_utf8_lossy(&requests[0]).parse().unwrap();
            return Ok((vec![vec![5u8; n]], Metadata::default()));
        }
        Ok((
            vec![requests.len().to_string().into_bytes()],
            Metadata::default(),
        ))
    }
}

#[derive(Default)]
pub struct SvcState {
    /// Releases every `Hold` call.
    pub gate: Notify,
    /// Messages `Flood` handlers queued.
    pub flood_sent: AtomicU64,
    /// Handlers that ended with a failed send or receive.
    pub handler_errors: AtomicU64,
}

pub struct TestSvc(pub Arc<SvcState>);

fn failed(st: &SvcState, e: RpcError) -> Status {
    st.handler_errors.fetch_add(1, Ordering::Relaxed);
    match e {
        RpcError::Status(s) => s,
        _ => Status {
            code: StatusCode::Cancelled,
            message: "stream failed".into(),
        },
    }
}

fn trailer(name: &str, n: u64) -> Metadata {
    Metadata {
        headers: vec![(name.to_string(), n.to_string().into_bytes())],
    }
}

async fn echo(st: Arc<SvcState>, tx: StreamTx, rx: StreamRx) -> Result<Metadata, Status> {
    let mut n = 0u64;
    while let Some(m) = rx.recv().await.map_err(|e| failed(&st, e))? {
        tx.send(&m).await.map_err(|e| failed(&st, e))?;
        n += 1;
    }
    Ok(trailer("x-count", n))
}

/// Request `"<count>:<size>"`: `count` replies of `size` bytes,
/// each starting with its index.
async fn count(st: Arc<SvcState>, tx: StreamTx, rx: StreamRx) -> Result<Metadata, Status> {
    let req = rx
        .recv()
        .await
        .map_err(|e| failed(&st, e))?
        .unwrap_or_default();
    let req = String::from_utf8(req).unwrap();
    let (n, size) = req.split_once(':').unwrap();
    let (n, size): (u32, usize) = (n.parse().unwrap(), size.parse().unwrap());
    for i in 0..n {
        let mut m = vec![0u8; size.max(4)];
        m[..4].copy_from_slice(&i.to_be_bytes());
        tx.send(&m).await.map_err(|e| failed(&st, e))?;
    }
    Ok(Metadata::default())
}

async fn sum(st: Arc<SvcState>, tx: StreamTx, rx: StreamRx) -> Result<Metadata, Status> {
    let mut total = 0u64;
    while let Some(m) = rx.recv().await.map_err(|e| failed(&st, e))? {
        total += String::from_utf8(m).unwrap().parse::<u64>().unwrap();
    }
    tx.send(total.to_string().as_bytes())
        .await
        .map_err(|e| failed(&st, e))?;
    Ok(Metadata::default())
}

/// Reads nothing until the gate opens, then counts the requests.
async fn hold(st: Arc<SvcState>, tx: StreamTx, rx: StreamRx) -> Result<Metadata, Status> {
    st.gate.notified().await;
    let mut n = 0u64;
    while rx.recv().await.map_err(|e| failed(&st, e))?.is_some() {
        n += 1;
    }
    tx.send(n.to_string().as_bytes())
        .await
        .map_err(|e| failed(&st, e))?;
    Ok(Metadata::default())
}

/// Sends 1 KiB messages until a send fails.
async fn flood(st: Arc<SvcState>, tx: StreamTx) -> Result<Metadata, Status> {
    let m = [7u8; 1024];
    loop {
        tx.send(&m).await.map_err(|e| failed(&st, e))?;
        st.flood_sent.fetch_add(1, Ordering::Relaxed);
    }
}

impl StreamingService for TestSvc {
    fn name(&self) -> &str {
        SERVICE
    }

    fn call(&self, method: &str, _md: &Metadata, tx: StreamTx, rx: StreamRx) -> CallFuture {
        let st = Arc::clone(&self.0);
        match method {
            "Echo" => Box::pin(echo(st, tx, rx)),
            "Count" => Box::pin(count(st, tx, rx)),
            "Sum" => Box::pin(sum(st, tx, rx)),
            "Hold" => Box::pin(hold(st, tx, rx)),
            "Flood" => Box::pin(flood(st, tx)),
            _ => Box::pin(async {
                Err(Status {
                    code: StatusCode::NotFound,
                    message: "no such method".into(),
                })
            }),
        }
    }
}

pub fn method(name: &str) -> Method {
    Method {
        service: SERVICE.into(),
        method: name.into(),
        kind: RpcKind::BidirectionalStreaming,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    H3,
    WsMux,
}

pub struct Fixture {
    pub kind: Kind,
    pub addr: String,
    pub server: Server,
    pub state: Arc<SvcState>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    client_tls: Option<TlsConfig>,
}

fn tls_pair() -> (TlsConfig, TlsConfig) {
    let params = CertificateParams::new(vec!["loopback.example".to_string()]).unwrap();
    let kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let (der, key) = (cert.der().to_vec(), kp.serialize_der());
    let mut server = TlsConfig::server(&[&der], &key).unwrap();
    server.set_alpn(&[ALPN_H3.as_bytes()]);
    let mut client = TlsConfig::client();
    client.add_root_cert(&der).unwrap();
    client.set_alpn(&[ALPN_H3.as_bytes()]);
    (client, server)
}

fn free_port(kind: Kind) -> u16 {
    match kind {
        Kind::H3 => std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port(),
        Kind::WsMux => std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port(),
    }
}

impl Fixture {
    pub fn start(kind: Kind) -> Self {
        Self::start_with(kind, |_| {})
    }

    /// [`start`](Self::start) with the server tuned by `tune`
    /// before it serves.
    pub fn start_with(kind: Kind, tune: impl FnOnce(&mut Server)) -> Self {
        let state = Arc::new(SvcState::default());
        let mut server = Server::new();
        tune(&mut server);
        server.register_streaming(Box::new(TestSvc(Arc::clone(&state))));
        server.register(Box::new(PlainSvc));
        let addr = format!("127.0.0.1:{}", free_port(kind));
        let stop = Arc::new(AtomicBool::new(false));
        let (client_tls, server_tls) = tls_pair();
        let (s, a, st) = (server.clone(), addr.clone(), Arc::clone(&stop));
        let thread = std::thread::spawn(move || match kind {
            Kind::H3 => s.listen_h3_until(&a, &server_tls, &st).unwrap(),
            Kind::WsMux => s.listen_ws_mux_until(&a, &st).unwrap(),
        });
        Fixture {
            kind,
            addr,
            server,
            state,
            stop,
            thread: Some(thread),
            client_tls: Some(client_tls),
        }
    }

    /// A channel whose first echo round trip worked (the server
    /// may still be binding when the first attempt goes out).
    pub fn connect(&self, liveness: Option<Liveness>) -> StreamChannel {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let ch = match self.kind {
                Kind::H3 => StreamChannel::connect_h3(
                    &self.addr,
                    self.client_tls.as_ref().unwrap(),
                    "loopback.example",
                    liveness,
                ),
                Kind::WsMux => StreamChannel::connect_ws_mux(&self.addr, "loopback", liveness),
            };
            if let Ok(ch) = ch
                && echo_once(&ch).is_ok()
            {
                return ch;
            }
            assert!(Instant::now() < deadline, "server never answered");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

pub fn echo_once(ch: &StreamChannel) -> Result<(), RpcError> {
    let (tx, rx) = ch.open(&method("Echo"), &Metadata::default())?;
    tx.blocking_send(b"ping")?;
    tx.close();
    let got = rx.blocking_recv()?;
    assert_eq!(got.as_deref(), Some(&b"ping"[..]));
    assert_eq!(rx.blocking_recv()?, None);
    Ok(())
}

/// Wait until `f` reads the same value for `quiet`, up to `max`;
/// returns the settled value.
pub fn settle(quiet: Duration, max: Duration, mut f: impl FnMut() -> u64) -> u64 {
    let end = Instant::now() + max;
    let mut last = f();
    let mut since = Instant::now();
    while Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
        let v = f();
        if v != last {
            last = v;
            since = Instant::now();
        } else if since.elapsed() >= quiet {
            return v;
        }
    }
    panic!("value kept changing: {last}");
}
