//! Message-by-message streaming over real sockets, on h3 and on
//! ws-mux: the three streaming shapes, status and cancel paths,
//! backpressure from a reader that stops (the sender stalls
//! within its windows while another call on the connection keeps
//! flowing), and an idle connection that costs no wakeups.

#![cfg(all(feature = "transport-h3", feature = "transport-ws-mux"))]

mod streaming_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use grpcx::{Liveness, Metadata, Method, RpcError, RpcKind, StatusCode};
use streaming_common::{Fixture, Kind, PLAIN, echo_once, method, settle};

/// Largest number of 1 KiB messages a stalled call may let its
/// sender queue: the sender's queue, its transport buffers and
/// the receiver's window, with margin.
const STALL_BOUND_MSGS: u64 = 3 * 1024;

fn bidi_echo(kind: Kind) {
    let f = Fixture::start(kind);
    let ch = f.connect(None);
    let (tx, rx) = ch.open(&method("Echo"), &Metadata::default()).unwrap();
    let rx = Arc::new(rx);
    let r2 = Arc::clone(&rx);
    let reader = std::thread::spawn(move || {
        let mut n = 0u32;
        while let Some(m) = r2.blocking_recv().unwrap() {
            assert_eq!(m, n.to_be_bytes().repeat(64));
            n += 1;
        }
        n
    });
    for i in 0..2000u32 {
        tx.blocking_send(&i.to_be_bytes().repeat(64)).unwrap();
    }
    tx.close();
    assert_eq!(reader.join().unwrap(), 2000);
    let t = rx.trailers().unwrap();
    assert_eq!(t.headers[0], ("x-count".to_string(), b"2000".to_vec()));
}

#[test]
fn bidi_echo_h3() {
    bidi_echo(Kind::H3);
}

#[test]
fn bidi_echo_ws_mux() {
    bidi_echo(Kind::WsMux);
}

fn server_and_client_streaming(kind: Kind) {
    let f = Fixture::start(kind);
    let ch = f.connect(None);
    // server streaming: one request, many replies, some larger
    // than a whole window
    let (tx, rx) = ch.open(&method("Count"), &Metadata::default()).unwrap();
    tx.blocking_send(b"40:300000").unwrap();
    drop(tx);
    for i in 0..40u32 {
        let m = rx.blocking_recv().unwrap().unwrap();
        assert_eq!(m.len(), 300_000);
        assert_eq!(m[..4], i.to_be_bytes());
    }
    assert_eq!(rx.blocking_recv().unwrap(), None);
    // client streaming: many requests, one reply
    let (tx, rx) = ch.open(&method("Sum"), &Metadata::default()).unwrap();
    for i in 1..=1000u64 {
        tx.blocking_send(i.to_string().as_bytes()).unwrap();
    }
    tx.close();
    assert_eq!(rx.blocking_recv().unwrap().unwrap(), b"500500");
    assert_eq!(rx.blocking_recv().unwrap(), None);
}

#[test]
fn server_and_client_streaming_h3() {
    server_and_client_streaming(Kind::H3);
}

#[test]
fn server_and_client_streaming_ws_mux() {
    server_and_client_streaming(Kind::WsMux);
}

fn status_and_cancel(kind: Kind) {
    let f = Fixture::start(kind);
    let ch = f.connect(None);
    let (_tx, rx) = ch.open(&method("Nope"), &Metadata::default()).unwrap();
    match rx.blocking_recv() {
        Err(RpcError::Status(s)) => assert_eq!(s.code, StatusCode::NotFound),
        other => panic!("expected NOT_FOUND, got {other:?}"),
    }
    // a client that walks away ends the server's handler
    let (tx, rx) = ch.open(&method("Flood"), &Metadata::default()).unwrap();
    assert!(rx.blocking_recv().unwrap().is_some());
    drop((tx, rx));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while f.state.handler_errors.load(Ordering::Relaxed) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the flood handler never saw the cancel"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    echo_once(&ch).unwrap();
}

#[test]
fn status_and_cancel_h3() {
    status_and_cancel(Kind::H3);
}

#[test]
fn status_and_cancel_ws_mux() {
    status_and_cancel(Kind::WsMux);
}

/// The client sends to a handler that does not read: the
/// client's sends stall within the bound, an echo call on the
/// same connection still works, and opening the gate delivers
/// every message.
fn stalled_server_reader(kind: Kind) {
    let f = Fixture::start(kind);
    let ch = Arc::new(f.connect(None));
    let (tx, rx) = ch.open(&method("Hold"), &Metadata::default()).unwrap();
    let sent = Arc::new(AtomicU64::new(0));
    let s2 = Arc::clone(&sent);
    let sender = std::thread::spawn(move || {
        for _ in 0..20_000 {
            tx.blocking_send(&[1u8; 1024]).unwrap();
            s2.fetch_add(1, Ordering::Relaxed);
        }
        tx.close();
    });
    let stalled = settle(Duration::from_millis(500), Duration::from_secs(20), || {
        sent.load(Ordering::Relaxed)
    });
    assert!(stalled < 20_000, "the sender never stalled");
    assert!(stalled <= STALL_BOUND_MSGS, "sender queued {stalled} KiB");
    for _ in 0..20 {
        echo_once(&ch).unwrap();
    }
    assert_eq!(sent.load(Ordering::Relaxed), stalled);
    f.state.gate.notify();
    sender.join().unwrap();
    assert_eq!(rx.blocking_recv().unwrap().unwrap(), b"20000");
}

#[test]
fn stalled_server_reader_h3() {
    stalled_server_reader(Kind::H3);
}

#[test]
fn stalled_server_reader_ws_mux() {
    stalled_server_reader(Kind::WsMux);
}

/// The server floods a client that does not read: the handler's
/// sends stall within the bound and other calls keep flowing.
fn stalled_client_reader(kind: Kind) {
    let f = Fixture::start(kind);
    let ch = f.connect(None);
    let (_tx, rx) = ch.open(&method("Flood"), &Metadata::default()).unwrap();
    let stalled = settle(Duration::from_millis(500), Duration::from_secs(20), || {
        f.state.flood_sent.load(Ordering::Relaxed)
    });
    assert!(
        stalled > 0 && stalled <= STALL_BOUND_MSGS,
        "server queued {stalled} KiB"
    );
    for _ in 0..20 {
        echo_once(&ch).unwrap();
    }
    assert_eq!(f.state.flood_sent.load(Ordering::Relaxed), stalled);
    // reading frees the flood again
    for _ in 0..stalled + 100 {
        rx.blocking_recv().unwrap().unwrap();
    }
    assert!(f.state.flood_sent.load(Ordering::Relaxed) > stalled);
}

#[test]
fn stalled_client_reader_h3() {
    stalled_client_reader(Kind::H3);
}

#[test]
fn stalled_client_reader_ws_mux() {
    stalled_client_reader(Kind::WsMux);
}

/// After a call, an idle connection with liveness off wakes
/// neither the client driver nor the server's connection task.
fn idle_costs_no_wakeups(kind: Kind) {
    let f = Fixture::start(kind);
    let ch = f.connect(Some(Liveness::OFF));
    for _ in 0..3 {
        echo_once(&ch).unwrap();
    }
    // let acks and delayed timers drain
    std::thread::sleep(Duration::from_millis(1500));
    let (c0, s0) = (ch.wakeups(), f.server.connection_wakeups());
    std::thread::sleep(Duration::from_secs(3));
    let (c1, s1) = (ch.wakeups(), f.server.connection_wakeups());
    assert_eq!((c1 - c0, s1 - s0), (0, 0), "idle wakeups client/server");
}

#[test]
fn idle_costs_no_wakeups_h3() {
    idle_costs_no_wakeups(Kind::H3);
}

#[test]
fn idle_costs_no_wakeups_ws_mux() {
    idle_costs_no_wakeups(Kind::WsMux);
}

/// A plain service on a windowed ws-mux link collects its
/// requests before answering: within the cap it answers, past it
/// the call fails with RESOURCE_EXHAUSTED instead of collecting on.
#[test]
fn plain_call_collects_within_a_cap() {
    let f = Fixture::start(Kind::WsMux);
    let ch = f.connect(None);
    let plain = |n: usize| {
        let m = Method {
            service: PLAIN.into(),
            method: "Count".into(),
            kind: RpcKind::ClientStreaming,
        };
        let (tx, rx) = ch.open(&m, &Metadata::default()).unwrap();
        let msg = vec![3u8; 64 * 1024];
        let sender = std::thread::spawn(move || {
            for _ in 0..n {
                if tx.blocking_send(&msg).is_err() {
                    break;
                }
            }
            tx.close();
        });
        let r = rx.blocking_recv();
        sender.join().unwrap();
        r
    };
    assert_eq!(plain(16).unwrap().unwrap(), b"16");
    match plain(160) {
        Err(RpcError::Status(s)) => assert_eq!(s.code, StatusCode::ResourceExhausted),
        other => panic!("10 MiB of requests: {other:?}"),
    }
}
