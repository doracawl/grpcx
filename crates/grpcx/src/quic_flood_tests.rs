//! The router when its connection tasks do not keep up, panic, or
//! serve a client that never calls.

use super::wt_tests::{Echo, Live, bound, configs, wait_for};
use super::{MAX_LEAVING, MAX_UNVALIDATED, RouterStats, serve_with};
use crate::transport_wt::{WtConn, drive_wt_conn};
use crate::wt_rpc::{RpcOverWt, WT_RPC_PATH};
use crate::{Metadata, Method, RpcKind, Server};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;
use grpcx_crypto::TlsConfig;
use std::net::UdpSocket;
use std::sync::Mutex;
use std::time::Instant;

/// What a client first sends: a real ClientHello.
fn initial(tls: &TlsConfig) -> Vec<Vec<u8>> {
    let params = grpcx_quic::TransportParams::default().encode();
    let mut c = grpcx_quic::QuicConnection::new_client(tls, "localhost", params).unwrap();
    c.pump(None).unwrap()
}

fn socket() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_nonblocking(true).unwrap();
    s
}

/// The runtime does not get to the connection tasks while Initials
/// keep coming: the tasks stay bounded, and those of connections
/// dropped meanwhile end without sending the first flight.
#[test]
fn tasks_of_dropped_connections_are_bounded_and_run_no_handshake() {
    const MOST: usize = MAX_UNVALIDATED + MAX_LEAVING;
    let (sock, addr) = bound();
    let (client_tls, server_tls) = configs();
    let stats = Arc::new(RouterStats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let live = Arc::new(AtomicUsize::new(0));
    // each task waits until its sender here is dropped
    let held = Arc::new(Mutex::new(Vec::new()));
    let (s2, st2, l2, h2) = (stats.clone(), stop.clone(), live.clone(), held.clone());
    let router = std::thread::spawn(move || {
        let mut server = Server::new();
        server.register(Box::new(Echo));
        let mut wt = false;
        serve_with(sock, &st2, &s2, None, |a| {
            let (tx, rx) = grpcx_rt::channel::<()>(1);
            h2.lock().unwrap().push(tx);
            l2.fetch_add(1, Ordering::Relaxed);
            let counted = Live(Arc::clone(&l2));
            wt = !wt;
            let drive: Pin<Box<dyn Future<Output = ()> + Send>> = if wt {
                let rpc = RpcOverWt::new(server.clone());
                let c = WtConn::new(&server_tls, a.cid, WT_RPC_PATH.as_bytes(), rpc).ok()?;
                Box::pin(drive_wt_conn(c, a, None))
            } else {
                let c = server.accept_h3_with_cid(&server_tls, a.cid).ok()?;
                let server = server.clone();
                Box::pin(crate::transport_h3::serve::drive_h3_conn(c, a, server))
            };
            Some(async move {
                let _counted = counted;
                let _ = rx.recv().await;
                drive.await;
            })
        })
        .unwrap();
    });
    let send = |from: &UdpSocket| {
        for dg in initial(&client_tls) {
            from.send_to(&dg, &addr).unwrap();
        }
    };
    // the first two, one task of each kind, are the first to be dropped
    let first = [socket(), socket()];
    for (i, s) in first.iter().enumerate() {
        send(s);
        wait_for("a task for it", 5, || live.load(Ordering::Relaxed) == i + 1);
    }
    let others = socket();
    let flood = |n: usize| {
        for _ in 0..n {
            send(&others);
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    wait_for("more Initials than the router keeps", 60, || {
        flood(40);
        live.load(Ordering::Relaxed) >= MOST
    });
    for _ in 0..10 {
        flood(40);
    }
    assert_eq!(live.load(Ordering::Relaxed), MOST, "tasks that did not end");
    assert!(stats.conns.load(Ordering::Relaxed) <= MAX_UNVALIDATED);

    held.lock().unwrap().clear();
    wait_for("the dropped connections' tasks to end", 30, || {
        live.load(Ordering::Relaxed) <= MAX_UNVALIDATED
    });
    let mut buf = [0u8; 2048];
    wait_for("an answer to one still in the table", 30, || {
        others.recv(&mut buf).is_ok()
    });
    for s in &first {
        assert!(s.recv(&mut buf).is_err(), "a dropped connection answered");
    }
    stop.store(true, Ordering::Relaxed);
    router.join().unwrap();
}

/// A connection task that panics leaves the table, and stopping the
/// router does not wait for it.
#[test]
fn a_panicking_task_is_counted_out() {
    let (sock, addr) = bound();
    let stats = Arc::new(RouterStats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicUsize::new(0));
    let (s2, st2, n2) = (stats.clone(), stop.clone(), started.clone());
    let router = std::thread::spawn(move || {
        serve_with(sock, &st2, &s2, None, |a| {
            n2.fetch_add(1, Ordering::Relaxed);
            Some(async move {
                let _ = a.rx.recv().await;
                panic!("a connection task that panics, as the test wants");
            })
        })
        .unwrap();
    });
    let (client_tls, _) = configs();
    let client = socket();
    for dg in initial(&client_tls) {
        client.send_to(&dg, &addr).unwrap();
    }
    wait_for("the task to start", 5, || {
        started.load(Ordering::Relaxed) == 1
    });
    // the router has published the new connection by now
    std::thread::sleep(Duration::from_millis(50));
    wait_for("the table to empty", 5, || {
        stats.conns.load(Ordering::Relaxed) == 0
    });
    let t0 = Instant::now();
    stop.store(true, Ordering::Relaxed);
    router.join().unwrap();
    assert!(t0.elapsed() < Duration::from_millis(1500), "waited for it");
}

/// An h3 connection that starts no call ends at its deadline; one
/// that made a call stays past it.
#[test]
fn an_h3_connection_without_a_call_ends_at_its_deadline() {
    let (sock, addr) = bound();
    let (client_tls, server_tls) = configs();
    let live = Arc::new(AtomicUsize::new(0));
    let l2 = Arc::clone(&live);
    let mut server = Server::new();
    server.register(Box::new(Echo));
    server.set_first_call_within(Some(Duration::from_millis(500)));
    server.set_admit(move |_| {
        l2.fetch_add(1, Ordering::Relaxed);
        Some(Box::new(Live(Arc::clone(&l2))))
    });
    let stop = Arc::new(AtomicBool::new(false));
    let st = Arc::clone(&stop);
    let t = std::thread::spawn(move || server.listen_h3_on_until(sock, &server_tls, &st));
    let method = Method {
        service: "test.Echo".into(),
        method: "Say".into(),
        kind: RpcKind::Unary,
    };
    let md = Metadata::default();
    let mut caller = crate::ConnectedChannel::connect_h3(&addr, &client_tls, "localhost").unwrap();
    assert_eq!(caller.call_unary(&method, &md, b"a").unwrap().0, b"a");
    // a client that answers everything and calls nothing
    let params = grpcx_quic::TransportParams::default().encode();
    let quic = grpcx_quic::QuicConnection::new_client(&client_tls, "localhost", params).unwrap();
    let mut h3 = grpcx_h3::Connection::new_client(quic, grpcx_h3::Settings::default()).unwrap();
    let (silent, epoch) = (socket(), Instant::now());
    silent.connect(&addr).unwrap();
    let mut pump = || {
        let mut buf = [0u8; 2048];
        let now = epoch.elapsed().as_micros() as u64;
        let got = silent.recv(&mut buf).ok();
        for out in h3.pump_at(got.map(|n| &buf[..n]), now).unwrap() {
            silent.send(&out).unwrap();
        }
    };
    wait_for("both to be let in", 5, || {
        pump();
        live.load(Ordering::Relaxed) == 2
    });
    wait_for("the silent one to end", 3, || {
        pump();
        live.load(Ordering::Relaxed) == 1
    });
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(caller.call_unary(&method, &md, b"b").unwrap().0, b"b");
    stop.store(true, Ordering::Relaxed);
    t.join().unwrap().unwrap();
}
