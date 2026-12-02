//! The router against hostile and ending connections, and a
//! reset gRPC-over-WebTransport call.

use crate::quic_router::{RouterStats, serve_with};
use crate::transport_wt::WtConn;
use crate::wt_rpc::{RpcOverWt, WT_RPC_PATH};
use crate::{Metadata, Method, RpcError, RpcKind, Server, Service};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;
use grpcx_crypto::TlsConfig;
use std::net::UdpSocket;
use std::time::Instant;

pub(super) struct Echo;

impl Service for Echo {
    fn name(&self) -> &str {
        "test.Echo"
    }
    fn dispatch(&self, _: &str, _: &Metadata, req: &[u8]) -> Result<(Vec<u8>, Metadata), RpcError> {
        Ok((req.to_vec(), Metadata::default()))
    }
}

pub(super) fn configs() -> (TlsConfig, TlsConfig) {
    let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let mut s = TlsConfig::server(&[cert.der()], &kp.serialize_der()).unwrap();
    s.set_alpn(&[b"h3"]);
    let mut c = TlsConfig::client();
    c.add_root_cert(cert.der()).unwrap();
    c.set_alpn(&[b"h3"]);
    (c, s)
}

/// A 1200-byte datagram that looks like a client Initial (v1,
/// 8-byte destination id) but whose payload is noise.
fn garbage_initial(seed: u8) -> Vec<u8> {
    let mut d = vec![0xc3, 0, 0, 0, 1, 8];
    d.extend_from_slice(&[seed; 8]);
    d.extend_from_slice(&[0, 0, 0x44, 0x9b]);
    d.extend((0..1200 - d.len()).map(|i| (i as u8).wrapping_mul(seed | 1)));
    d
}

/// A bound router socket and its address.
pub(super) fn bound() -> (UdpSocket, String) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap().to_string();
    (sock, addr)
}

pub(super) fn wait_for(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn ended_tasks_leave_the_table_without_further_datagrams() {
    let (sock, addr) = bound();
    let stats = Arc::new(RouterStats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicUsize::new(0));
    let (s2, a2, st2, n2) = (stats.clone(), sock, stop.clone(), started.clone());
    let router = std::thread::spawn(move || {
        // each task ends after its first datagram, like a
        // connection that closed
        serve_with(a2, &st2, &s2, None, |a| {
            n2.fetch_add(1, Ordering::Relaxed);
            Some(async move {
                let _ = a.rx.recv().await;
            })
        })
        .unwrap();
    });
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    // UDP gives no sign the router is bound yet: send until 40
    // tasks have started
    wait_for("tasks to start", 10, || {
        for i in 0..40u8 {
            client.send_to(&garbage_initial(i + 1), &addr).unwrap();
        }
        std::thread::sleep(Duration::from_millis(50));
        started.load(Ordering::Relaxed) >= 40
    });
    wait_for("the table to empty", 5, || {
        stats.conns.load(Ordering::Relaxed) == 0 && stats.routes.load(Ordering::Relaxed) == 0
    });
    stop.store(true, Ordering::Relaxed);
    router.join().unwrap();
}

#[test]
fn garbage_initials_time_out_and_a_real_client_still_gets_in() {
    let (sock, addr) = bound();
    let (client_tls, server_tls) = configs();
    let stats = Arc::new(RouterStats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, a2, st2) = (stats.clone(), sock, stop.clone());
    let router = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(Echo));
        serve_with(a2, &st2, &s2, None, |a| {
            let mut conn = server.accept_h3_with_cid(&server_tls, a.cid).ok()?;
            conn.set_handshake_timeout_us(300_000);
            let server = server.clone();
            Some(crate::transport_h3::serve::drive_h3_conn(conn, a, server))
        })
        .unwrap();
    });
    let junk = UdpSocket::bind("127.0.0.1:0").unwrap();
    // send until the router is up and holds all 60
    wait_for("garbage connections", 10, || {
        for i in 0..60u8 {
            junk.send_to(&garbage_initial(i + 1), &addr).unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
        stats.conns.load(Ordering::Relaxed) == 60
    });
    // nothing completes them: the handshake deadline ends them
    // although server liveness is off
    wait_for("the deadline", 5, || {
        stats.conns.load(Ordering::Relaxed) == 0
    });

    let mut ch = crate::ConnectedChannel::connect_h3(&addr, &client_tls, "localhost").unwrap();
    let method = Method {
        service: "test.Echo".into(),
        method: "Say".into(),
        kind: RpcKind::Unary,
    };
    let (resp, _) = ch.call_unary(&method, &Metadata::default(), b"hi").unwrap();
    assert_eq!(resp, b"hi");
    assert_eq!(stats.conns.load(Ordering::Relaxed), 1);
    stop.store(true, Ordering::Relaxed);
    router.join().unwrap();
}

#[test]
fn a_reset_call_leaves_no_state_behind() {
    use grpcx_h3::{Connection as H3, Settings};
    let (client_tls, server_tls) = configs();
    let mut server = Server::new();
    server.register(Box::new(Echo));
    let cid = grpcx_quic::random_cid().unwrap();
    let mut s = WtConn::new(
        &server_tls,
        cid,
        WT_RPC_PATH.as_bytes(),
        RpcOverWt::new(server),
    )
    .unwrap();
    let quic = grpcx_quic::QuicConnection::new_client(
        &client_tls,
        "localhost",
        grpcx_quic::TransportParams::default().encode(),
    )
    .unwrap();
    let settings = Settings {
        enable_connect_protocol: true,
        h3_datagram: true,
        webtransport: true,
        ..Settings::default()
    };
    let mut c = H3::new_client(quic, settings).unwrap();
    let mut to_s: Vec<Vec<u8>> = Vec::new();
    let run = |c: &mut H3, s: &mut WtConn<RpcOverWt>, to_s: &mut Vec<Vec<u8>>, n: usize| {
        for _ in 0..n {
            let mut to_c = Vec::new();
            for d in to_s.drain(..) {
                to_c.extend(s.pump(Some(&d)).unwrap());
            }
            assert!(s.service().unwrap());
            to_c.extend(s.pump(None).unwrap());
            for d in to_c {
                to_s.extend(c.pump(Some(&d)).unwrap());
            }
            to_s.extend(c.pump(None).unwrap());
        }
    };
    run(&mut c, &mut s, &mut to_s, 8);
    let mut session =
        grpcx_wt::Session::open(&mut c, b"localhost", WT_RPC_PATH.as_bytes()).unwrap();
    for _ in 0..8 {
        run(&mut c, &mut s, &mut to_s, 1);
        let _ = session.poll_open(&mut c).unwrap();
    }
    assert!(session.is_ready());
    // a call that starts (a header record, no END_STREAM) and is
    // then reset by the client
    let sid = session.open_bi(&mut c).unwrap().stream_id();
    session
        .write_stream(&mut c, sid, &[0, 0, 0, 5, 0, 0, 0, 1, 0x01], false)
        .unwrap();
    run(&mut c, &mut s, &mut to_s, 4);
    assert_eq!(s.handler_mut().calls_len(), 1);
    c.reset_stream_raw(sid, 0x10c);
    run(&mut c, &mut s, &mut to_s, 6);
    assert_eq!(s.handler_mut().calls_len(), 0);
    // a stream reset before the server saw any of it, and one
    // reset after the signal but before its session id
    let early = session.open_bi(&mut c).unwrap().stream_id();
    c.reset_stream_raw(early, 0x10c);
    let raw = c.open_bi_raw();
    c.write_stream_raw(raw, &[0x40, 0x41], false).unwrap();
    run(&mut c, &mut s, &mut to_s, 2);
    c.reset_stream_raw(raw, 0x10c);
    run(&mut c, &mut s, &mut to_s, 6);
    assert_eq!(s.handler_mut().calls_len(), 0);
    assert_eq!(s.session_streams(), 0);
}

/// Counts the connections an admission check let in and that have
/// not ended yet.
pub(super) struct Live(pub(super) Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Initials that never answer (as from forged addresses) start
/// connections but never reach the admission check; a real client
/// reaches it once, and what it kept is dropped with the router.
#[test]
fn the_check_sees_only_clients_that_validated_their_address() {
    let (sock, addr) = bound();
    let (client_tls, server_tls) = configs();
    let stats = Arc::new(RouterStats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(AtomicUsize::new(0));
    let live = Arc::new(AtomicUsize::new(0));
    let (s2, a2, st2) = (stats.clone(), sock, stop.clone());
    let (q2, l2) = (asked.clone(), live.clone());
    let router = std::thread::spawn(move || {
        let admit = move |_: core::net::SocketAddr| -> Option<crate::Admitted> {
            q2.fetch_add(1, Ordering::Relaxed);
            l2.fetch_add(1, Ordering::Relaxed);
            Some(Box::new(Live(Arc::clone(&l2))))
        };
        let mut server = Server::new();
        server.register(Box::new(Echo));
        serve_with(a2, &st2, &s2, Some(&admit), |a| {
            let mut conn = server.accept_h3_with_cid(&server_tls, a.cid).ok()?;
            conn.set_handshake_timeout_us(300_000);
            let server = server.clone();
            Some(crate::transport_h3::serve::drive_h3_conn(conn, a, server))
        })
        .unwrap();
    });
    let junk = UdpSocket::bind("127.0.0.1:0").unwrap();
    wait_for("garbage connections", 10, || {
        for i in 0..40u8 {
            junk.send_to(&garbage_initial(i + 1), &addr).unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
        stats.unvalidated.load(Ordering::Relaxed) == 40
    });
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "no unvalidated address is checked"
    );

    let mut ch = crate::ConnectedChannel::connect_h3(&addr, &client_tls, "localhost").unwrap();
    let method = Method {
        service: "test.Echo".into(),
        method: "Say".into(),
        kind: RpcKind::Unary,
    };
    let (resp, _) = ch.call_unary(&method, &Metadata::default(), b"hi").unwrap();
    assert_eq!(resp, b"hi");
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "checked once, when validated"
    );
    assert_eq!(live.load(Ordering::Relaxed), 1);
    wait_for("the garbage to time out", 5, || {
        stats.conns.load(Ordering::Relaxed) == 1 && stats.unvalidated.load(Ordering::Relaxed) == 0
    });
    stop.store(true, Ordering::Relaxed);
    router.join().unwrap();
    assert_eq!(
        live.load(Ordering::Relaxed),
        0,
        "dropped with its connection"
    );
    drop(ch);
}

/// More Initials than the unvalidated places, and than the files a
/// process may open by default: the listener keeps serving and the
/// newest client gets in.
#[test]
fn a_flood_past_the_unvalidated_places_leaves_the_listener_serving() {
    const PLACES: usize = 1024;
    let (sock, addr) = bound();
    let (client_tls, server_tls) = configs();
    let stats = Arc::new(RouterStats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, a2, st2) = (stats.clone(), sock, stop.clone());
    let router = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(Echo));
        serve_with(a2, &st2, &s2, None, |a| {
            let conn = server.accept_h3_with_cid(&server_tls, a.cid).ok()?;
            let server = server.clone();
            Some(crate::transport_h3::serve::drive_h3_conn(conn, a, server))
        })
        .unwrap();
    });
    let junk = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut n = 0u32;
    let mut flood = |count: usize| {
        for _ in 0..count {
            n += 1;
            let mut d = garbage_initial(1);
            d[6..10].copy_from_slice(&n.to_be_bytes());
            junk.send_to(&d, &addr).unwrap();
        }
    };
    wait_for("every unvalidated place to be taken", 9, || {
        flood(50);
        std::thread::sleep(Duration::from_millis(5));
        stats.unvalidated.load(Ordering::Relaxed) == PLACES
    });
    flood(50);
    let mut ch = crate::ConnectedChannel::connect_h3(&addr, &client_tls, "localhost").unwrap();
    let method = Method {
        service: "test.Echo".into(),
        method: "Say".into(),
        kind: RpcKind::Unary,
    };
    let (resp, _) = ch.call_unary(&method, &Metadata::default(), b"hi").unwrap();
    assert_eq!(resp, b"hi");
    assert!(stats.unvalidated.load(Ordering::Relaxed) <= PLACES);
    stop.store(true, Ordering::Relaxed);
    router.join().unwrap();
}
