//! L2-Runtime serve acceptance (charter 2026-06-12): the
//! shared TCP accept loop dispatches connections on a
//! work-stealing runtime — one slow RPC must no longer
//! head-of-line block every other connection.
//!
//! Concurrency is observed INSIDE the service (an atomic
//! enter/exit counter recording its high-water mark), not
//! through wall-clock bounds — noise-immune: a call alone
//! in flight waits briefly for a second one, so a parallel
//! server shows overlap however the clients' handshakes
//! spread out, and a serial one stays at high-water 1.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use grpcx::{Metadata, Method, RpcError, RpcKind, Server, Service};

const SLEEP_MS: u64 = 5;
const CLIENTS: usize = 8;

struct SlowEcho {
    live: Arc<AtomicUsize>,
    high_water: Arc<AtomicUsize>,
}

impl Service for SlowEcho {
    fn name(&self) -> &str {
        "test.v1.SlowEcho"
    }
    fn dispatch(
        &self,
        _method: &str,
        _metadata: &Metadata,
        request: &[u8],
    ) -> Result<(Vec<u8>, Metadata), RpcError> {
        let now = self.live.fetch_add(1, Ordering::AcqRel) + 1;
        self.high_water.fetch_max(now, Ordering::AcqRel);
        std::thread::sleep(std::time::Duration::from_millis(SLEEP_MS));
        self.live.fetch_sub(1, Ordering::AcqRel);
        Ok((request.to_vec(), Metadata::default()))
    }
}

/// Parallelism probe: a call that finds no other call in
/// flight waits (up to `OVERLAP_WAIT`) for one to enter, so
/// overlap is observed whenever the server can run two
/// calls at once, however the clients' arrivals spread out.
struct Overlap {
    live: Arc<AtomicUsize>,
    high_water: Arc<AtomicUsize>,
}

const OVERLAP_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

impl Service for Overlap {
    fn name(&self) -> &str {
        "test.v1.SlowEcho"
    }
    fn dispatch(
        &self,
        _method: &str,
        _metadata: &Metadata,
        request: &[u8],
    ) -> Result<(Vec<u8>, Metadata), RpcError> {
        let now = self.live.fetch_add(1, Ordering::AcqRel) + 1;
        self.high_water.fetch_max(now, Ordering::AcqRel);
        let start = std::time::Instant::now();
        while self.high_water.load(Ordering::Acquire) < 2 && start.elapsed() < OVERLAP_WAIT {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        self.live.fetch_sub(1, Ordering::AcqRel);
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

fn free_port_addr() -> String {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap().to_string();
    drop(probe);
    addr
}

/// Fire `CLIENTS` parallel unary calls via `connect`,
/// asserting byte-exact echoes; returns when all complete.
fn fire_clients(addr: &str, connect: fn(&str) -> Result<grpcx::ConnectedChannel, RpcError>) {
    let mut joins = Vec::new();
    for i in 0..CLIENTS {
        let addr = addr.to_string();
        joins.push(std::thread::spawn(move || {
            let mut conn = {
                let mut tries = 0;
                loop {
                    match connect(&addr) {
                        Ok(c) => break c,
                        Err(_) if tries < 200 => {
                            tries += 1;
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(e) => panic!("connect: {e:?}"),
                    }
                }
            };
            let payload = format!("client-{i}");
            let (resp, _) = conn
                .call_unary(&method(), &Metadata::default(), payload.as_bytes())
                .expect("call");
            assert_eq!(resp, payload.as_bytes(), "echo must be byte-exact");
        }));
    }
    for j in joins {
        j.join().expect("client thread");
    }
}

fn run_parallelism_case(
    listen: impl FnOnce(Server, String, Arc<AtomicBool>) + Send + 'static,
    connect: fn(&str) -> Result<grpcx::ConnectedChannel, RpcError>,
) {
    let addr = free_port_addr();
    let live = Arc::new(AtomicUsize::new(0));
    let high_water = Arc::new(AtomicUsize::new(0));

    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let server_addr = addr.clone();
    let svc = Overlap {
        live: live.clone(),
        high_water: high_water.clone(),
    };
    let server_thread = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(svc));
        listen(server, server_addr, server_stop);
    });

    fire_clients(&addr, connect);

    let observed = high_water.load(Ordering::Acquire);
    assert!(
        observed >= 2,
        "dispatch must overlap across connections (observed high-water {observed})"
    );

    stop.store(true, Ordering::Relaxed);
    server_thread.join().unwrap();
}

#[test]
fn slow_rpcs_are_served_in_parallel_h2c() {
    run_parallelism_case(
        |server, addr, stop| server.listen_h2c_until(&addr, &stop).unwrap(),
        |addr| grpcx::ConnectedChannel::connect_h2c(addr, addr),
    );
}

#[test]
fn slow_rpcs_are_served_in_parallel_tcp_mux() {
    run_parallelism_case(
        |server, addr, stop| server.listen_tcp_mux_until(&addr, &stop).unwrap(),
        |addr| grpcx::ConnectedChannel::connect_tcp_mux(addr, addr),
    );
}

/// Registering after a serve loop holds the registry must
/// panic with the documented message (and re-open once the
/// loop stops).
#[test]
fn register_while_serving_panics() {
    fn slow_echo() -> SlowEcho {
        SlowEcho {
            live: Arc::new(AtomicUsize::new(0)),
            high_water: Arc::new(AtomicUsize::new(0)),
        }
    }
    let mut server = Server::new();
    server.register(Box::new(slow_echo()));
    let shared = server.clone(); // simulates a live serve loop's clone
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        server.register(Box::new(slow_echo()));
    }))
    .is_err();
    assert!(panicked, "register with a live clone must panic");
    drop(shared);
    server.register(Box::new(slow_echo())); // unique again — re-opens
    assert_eq!(server.service_count(), 2);
}

/// Close-out measurement (run explicitly: `--ignored`):
/// an idle threaded server must park, not yield-spin —
/// process CPU over 3 s idle should be ~ms, not ~3 s per
/// spinning thread. Asserted at a generous 0.5 s so
/// machine noise can't flake it.
#[test]
#[ignore = "timing probe — run explicitly for the close-out number"]
fn idle_threaded_server_parks_instead_of_spinning() {
    #[repr(C)]
    struct Timeval(i64, i32);
    #[repr(C)]
    struct Rusage {
        ru_utime: Timeval,
        ru_stime: Timeval,
        _rest: [u8; 14 * 8],
    }
    unsafe extern "C" {
        fn getrusage(who: i32, usage: *mut core::ffi::c_void) -> i32;
    }
    fn cpu_time_s() -> f64 {
        let mut ru: Rusage = unsafe { core::mem::zeroed() };
        unsafe { getrusage(0, &mut ru as *mut _ as *mut core::ffi::c_void) };
        ru.ru_utime.0 as f64
            + ru.ru_utime.1 as f64 / 1e6
            + ru.ru_stime.0 as f64
            + ru.ru_stime.1 as f64 / 1e6
    }

    let addr = free_port_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let server_addr = addr.clone();
    let server_thread = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(SlowEcho {
            live: Arc::new(AtomicUsize::new(0)),
            high_water: Arc::new(AtomicUsize::new(0)),
        }));
        server.listen_h2c_until(&server_addr, &server_stop).unwrap();
    });
    // One connection so a conn task is parked too, then idle.
    let _conn = {
        let mut tries = 0;
        loop {
            match grpcx::ConnectedChannel::connect_h2c(&addr, &addr) {
                Ok(c) => break c,
                Err(_) if tries < 200 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("connect: {e:?}"),
            }
        }
    };
    std::thread::sleep(std::time::Duration::from_millis(200));
    let c0 = cpu_time_s();
    std::thread::sleep(std::time::Duration::from_secs(3));
    let used = cpu_time_s() - c0;
    println!("idle 3 s: {used:.3} s CPU");
    assert!(used < 0.5, "idle server burned {used:.3} s CPU in 3 s");

    stop.store(true, Ordering::Relaxed);
    server_thread.join().unwrap();
}

/// THE liveness headline (charter 2026-06-12): the exact
/// scenario that surfaced the stall/deadline conflation —
/// a handler far slower than the old ~32 ms IDLE_STALL,
/// hit by 8 concurrent clients. Liveness now belongs to
/// the transport (the link is demonstrably alive), so
/// every call must complete.
#[test]
fn slow_handlers_no_longer_stall_clients() {
    struct VerySlowEcho;
    impl Service for VerySlowEcho {
        fn name(&self) -> &str {
            "test.v1.SlowEcho"
        }
        fn dispatch(
            &self,
            _m: &str,
            _md: &Metadata,
            request: &[u8],
        ) -> Result<(Vec<u8>, Metadata), RpcError> {
            std::thread::sleep(std::time::Duration::from_millis(100));
            Ok((request.to_vec(), Metadata::default()))
        }
    }

    let addr = free_port_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let server_addr = addr.clone();
    let server_thread = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(VerySlowEcho));
        server.listen_h2c_until(&server_addr, &server_stop).unwrap();
    });

    fire_clients(&addr, |addr| {
        grpcx::ConnectedChannel::connect_h2c(addr, addr)
    });

    stop.store(true, Ordering::Relaxed);
    server_thread.join().unwrap();
}

/// Connection reuse across an idle gap longer than the
/// (shrunk) liveness windows: gap forgiveness on the
/// client + liveness-off server defaults must keep the
/// connection usable.
#[test]
fn idle_connection_survives_between_calls() {
    let addr = free_port_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let server_addr = addr.clone();
    let server_thread = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(SlowEcho {
            live: Arc::new(AtomicUsize::new(0)),
            high_water: Arc::new(AtomicUsize::new(0)),
        }));
        server.listen_h2c_until(&server_addr, &server_stop).unwrap();
    });

    let mut conn = {
        let mut tries = 0;
        loop {
            match grpcx::ConnectedChannel::connect_h2c(&addr, &addr) {
                Ok(c) => break c,
                Err(_) if tries < 200 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("connect: {e:?}"),
            }
        }
    };
    let (r1, _) = conn
        .call_unary(&method(), &Metadata::default(), b"first")
        .expect("first call");
    assert_eq!(r1, b"first");
    // Shrink the windows only now: during a call the server must
    // answer within the idle timeout, and a server whose threads are
    // still starting on a loaded box can stay silent for hundreds of
    // ms. The first call proves nothing about the gap, so it runs
    // under the defaults; the second still has to answer within 1 s.
    conn.channel_mut()
        .set_link_liveness(
            std::time::Duration::from_millis(100),
            std::time::Duration::from_secs(1),
        )
        .unwrap();
    // Idle far past the idle timeout — nobody pumps the
    // blocking client between calls; the next pump's clock
    // jump must be forgiven, not declared a dead link.
    std::thread::sleep(std::time::Duration::from_millis(2500));
    let (r2, _) = conn
        .call_unary(&method(), &Metadata::default(), b"second")
        .expect("call after idle gap must succeed");
    assert_eq!(r2, b"second");

    stop.store(true, Ordering::Relaxed);
    server_thread.join().unwrap();
}

/// h3/UDP form (charter 2026-06-12, multi-core listen_h3):
/// router thread + task-per-conn — same high-water assert
/// as the TCP cases, over real UDP sockets with TLS.
#[test]
fn slow_rpcs_are_served_in_parallel_h3() {
    const SERVER_NAME: &str = "loopback.example";
    let params = rcgen::CertificateParams::new(vec![SERVER_NAME.to_string()]).unwrap();
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let (cert_der, key_der) = (cert.der().to_vec(), kp.serialize_der());

    let mut server_cfg = grpcx_crypto::TlsConfig::server(&[&cert_der], &key_der).unwrap();
    server_cfg.set_alpn(&[grpcx::ALPN_H3.as_bytes()]);
    let mut client_cfg = grpcx_crypto::TlsConfig::client();
    client_cfg.add_root_cert(&cert_der).unwrap();
    client_cfg.set_alpn(&[grpcx::ALPN_H3.as_bytes()]);
    let client_cfg = Arc::new(client_cfg);

    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let live = Arc::new(AtomicUsize::new(0));
    let high_water = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let server_addr = addr.clone();
    let svc = Overlap {
        live: live.clone(),
        high_water: high_water.clone(),
    };
    let server_thread = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(svc));
        server
            .listen_h3_until(&server_addr, &server_cfg, &server_stop)
            .unwrap();
    });

    let mut joins = Vec::new();
    for i in 0..CLIENTS {
        let addr = addr.clone();
        let client_cfg = Arc::clone(&client_cfg);
        joins.push(std::thread::spawn(move || {
            // UDP has no connect()-time reachability signal:
            // racing the server's bind surfaces at the FIRST
            // call instead (Linux delivers the ICMP
            // port-unreachable as ECONNREFUSED on the
            // connected socket — parity with the TCP forms'
            // connect-refused, where the sibling tests retry
            // connect()). Retry the connect+first-call pair
            // with a FRESH conn each time: the old socket
            // keeps the queued ICMP error.
            let payload = format!("client-{i}");
            let mut tries = 0;
            let resp = loop {
                let attempt = grpcx::ConnectedChannel::connect_h3(&addr, &client_cfg, SERVER_NAME)
                    .and_then(|mut conn| {
                        conn.call_unary(&method(), &Metadata::default(), payload.as_bytes())
                    });
                match attempt {
                    Ok((resp, _)) => break resp,
                    Err(_) if tries < 200 => {
                        tries += 1;
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(e) => panic!("connect+call: {e:?}"),
                }
            };
            assert_eq!(resp, payload.as_bytes(), "echo must be byte-exact");
        }));
    }
    for j in joins {
        j.join().expect("client thread");
    }

    let observed = high_water.load(Ordering::Acquire);
    assert!(
        observed >= 2,
        "h3 dispatch must overlap across connections (observed high-water {observed})"
    );

    stop.store(true, Ordering::Relaxed);
    server_thread.join().unwrap();
}
