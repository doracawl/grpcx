//! Message-by-message streaming over real sockets, on h3 and on
//! ws-mux: the three streaming shapes, status and cancel paths,
//! backpressure from a reader that stops (the sender stalls
//! within its windows while another call on the connection keeps
//! flowing), and an idle connection that costs no wakeups.

#![cfg(all(feature = "transport-h3", feature = "transport-ws-mux"))]

mod streaming_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use grpcx::{Liveness, Metadata, Method, RpcError, RpcKind, StatusCode};
use streaming_common::plain::PLAIN;
use streaming_common::{Fixture, Kind, echo_once, method, settle, started};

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
    // a quiet spell before the first send would read as a stall
    started("the sender", || sent.load(Ordering::Relaxed));
    let stalled = settle(Duration::from_millis(500), Duration::from_secs(20), || {
        sent.load(Ordering::Relaxed)
    });
    assert!(stalled < 20_000, "the sender never stalled");
    assert!(stalled <= STALL_BOUND_MSGS, "sender queued {stalled} KiB");
    // a quiet spell can be a scheduling pause short of the windows;
    // a second one makes the reading the point where they ran out
    let held = settle(Duration::from_millis(500), Duration::from_secs(20), || {
        sent.load(Ordering::Relaxed)
    });
    assert!(held <= STALL_BOUND_MSGS, "sender queued {held} KiB");
    for _ in 0..20 {
        echo_once(&ch).unwrap();
    }
    // settled, so credit the echoes leaked is used before the reading
    let after = settle(Duration::from_millis(500), Duration::from_secs(20), || {
        sent.load(Ordering::Relaxed)
    });
    assert_eq!(after, held, "the echo calls gave the held stream credit");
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
    started("the flood handler", || {
        f.state.flood_sent.load(Ordering::Relaxed)
    });
    let stalled = settle(Duration::from_millis(500), Duration::from_secs(20), || {
        f.state.flood_sent.load(Ordering::Relaxed)
    });
    assert!(stalled <= STALL_BOUND_MSGS, "server queued {stalled} KiB");
    // as in stalled_server_reader: the first quiet spell may come
    // before the windows run out
    let held = settle(Duration::from_millis(500), Duration::from_secs(20), || {
        f.state.flood_sent.load(Ordering::Relaxed)
    });
    assert!(held <= STALL_BOUND_MSGS, "server queued {held} KiB");
    for _ in 0..20 {
        echo_once(&ch).unwrap();
    }
    let after = settle(Duration::from_millis(500), Duration::from_secs(20), || {
        f.state.flood_sent.load(Ordering::Relaxed)
    });
    assert_eq!(after, held, "the echo calls gave the flood credit");
    // reading frees the flood again; a flood that never runs must
    // fail here, not hang
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for _ in 0..held + 100 {
            rx.blocking_recv().unwrap().unwrap();
        }
        done_tx.send(()).unwrap();
    });
    match done_rx.recv_timeout(Duration::from_secs(20)) {
        Ok(()) => reader.join().unwrap(),
        // the reader dropped its sender by panicking: report that
        Err(RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(reader.join().unwrap_err())
        }
        Err(RecvTimeoutError::Timeout) => panic!("the flood did not resume after reading"),
    }
    assert!(f.state.flood_sent.load(Ordering::Relaxed) > held);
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

/// A raw ws-mux client that opens `calls` Flood calls (on a
/// windowed link when `windowed`) and then never reads.
fn stuck_peer(addr: &str, calls: u32, windowed: bool) -> std::net::TcpStream {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    let hs = grpcx_ws::Handshake {
        request_key: "dGhlIHNhbXBsZSBub25jZQ==".into(),
        subprotocols: if windowed {
            vec![grpcx::WS_MUX_WINDOW_PROTOCOL.into()]
        } else {
            Vec::new()
        },
        ..grpcx_ws::Handshake::default()
    };
    let req = grpcx_ws::perform_client_handshake_request(addr, "/grpcx-ws-mux", &hs);
    s.write_all(req.as_bytes()).unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    let h = grpcx::encode_request_headers(
        streaming_common::SERVICE,
        "Flood",
        "loopback",
        &Metadata::default(),
    );
    for i in 0..calls {
        let f = grpcx::encode_mux_frame(
            2 * i + 1,
            grpcx::MUX_HEADERS,
            false,
            &grpcx::encode_header_list(&h),
        );
        let mut wire = Vec::new();
        grpcx_ws::encode_frame(
            &grpcx_ws::Frame {
                fin: true,
                rsv1: false,
                rsv2: false,
                rsv3: false,
                opcode: grpcx_ws::Opcode::Binary,
                mask: Some([1, 2, 3, 4]),
                payload: f,
            },
            &mut wire,
        );
        s.write_all(&wire).unwrap();
    }
    s
}

/// Peers that stop reading while the server has megabytes for
/// them, more of them than the server has worker threads, park
/// their connections instead of occupying the workers: another
/// client's calls still complete, and the parked connections do
/// not wake while it makes them. Neither check reads a clock
/// against a latency, which would measure the host's scheduling.
#[test]
fn stuck_peers_do_not_stall_the_server() {
    let f = Fixture::start(Kind::WsMux);
    let ch = Arc::new(f.connect(None));
    let stuck: Vec<_> = (0..12).map(|_| stuck_peer(&f.addr, 32, true)).collect();
    let sent = || f.state.flood_sent.load(Ordering::Relaxed);
    started("the flood handlers", sent);
    // let the server fill their sockets
    settle(Duration::from_millis(500), Duration::from_secs(20), sent);
    // workers held by the stuck peers would never serve the
    // echoes: fail after a bound instead of hanging
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let c2 = Arc::clone(&ch);
    let echoes = std::thread::spawn(move || {
        for _ in 0..20 {
            echo_once(&c2).unwrap();
        }
        done_tx.send(()).unwrap();
    });
    match done_rx.recv_timeout(Duration::from_secs(20)) {
        Ok(()) => echoes.join().unwrap(),
        Err(RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(echoes.join().unwrap_err())
        }
        Err(RecvTimeoutError::Timeout) => panic!("20 echoes did not finish in 20 s"),
    }
    // a quiet spell can be a scheduling pause short of full
    // sockets; a second one makes the window below start parked
    settle(Duration::from_millis(500), Duration::from_secs(20), sent);
    let w0 = f.server.connection_wakeups();
    std::thread::sleep(Duration::from_secs(1));
    let wakes = f.server.connection_wakeups() - w0;
    assert!(wakes <= 5, "{wakes} connection wakeups in 1 s while parked");
    drop(stuck);
}

/// On a link without windows a call's sends are not held back by
/// credit, only by the socket: a peer that stops reading leaves
/// the server with a bounded backlog, the handler stops sending,
/// and the connection parks instead of turning over.
#[test]
fn unwindowed_stuck_peer_parks_its_connection() {
    let f = Fixture::start(Kind::WsMux);
    let _warm = f.connect(None);
    let stuck = stuck_peer(&f.addr, 1, false);
    // 1 KiB messages: 64 Ki of them is 64 MiB, far past the
    // socket buffers and the server's backlog limit
    let cap = 64 * 1024;
    let sent = || {
        let n = f.state.flood_sent.load(Ordering::Relaxed);
        assert!(
            n < cap,
            "the handler sent {n} messages to a peer that reads none"
        );
        n
    };
    settle(Duration::from_millis(500), Duration::from_secs(20), sent);
    let w0 = f.server.connection_wakeups();
    std::thread::sleep(Duration::from_secs(1));
    let wakes = f.server.connection_wakeups() - w0;
    assert!(wakes <= 5, "{wakes} connection wakeups in 1 s while parked");
    sent();
    drop(stuck);
}

/// Many calls on a link without windows each have messages queued
/// when the backlog empties: one round hands over no more than the
/// room left below the backlog limit, not a share of every call,
/// so what the handlers could send stays near their own queues.
#[test]
fn many_unwindowed_calls_keep_the_backlog_bounded() {
    let f = Fixture::start(Kind::WsMux);
    let _warm = f.connect(None);
    let calls = 1000u64;
    let stuck = stuck_peer(&f.addr, calls as u32, false);
    // each handler queues 64 KiB of 1 KiB messages; on top come the
    // server's 1 MiB backlog and the loopback socket buffers. A
    // round that took up to 64 KiB from every call could add
    // another 64 messages per call.
    let cap = calls * 64 + 32 * 1024;
    let sent = || {
        let n = f.state.flood_sent.load(Ordering::Relaxed);
        assert!(
            n < cap,
            "the handlers sent {n} messages to a peer that reads none"
        );
        n
    };
    settle(Duration::from_millis(500), Duration::from_secs(30), sent);
    sent();
    drop(stuck);
}

/// A peer that neither reads nor writes while the server has a
/// full backlog for it is closed after the send-stall limit.
#[test]
fn a_peer_that_takes_nothing_is_closed() {
    use std::io::Read;
    let f = Fixture::start_with(Kind::WsMux, |s| {
        s.set_max_send_stall(Duration::from_secs(1))
    });
    let _warm = f.connect(None);
    let mut stuck = stuck_peer(&f.addr, 1, false);
    // the flood handler fails once the server drops the connection;
    // a fixed wait would read too early when the server is starved
    // of CPU, and reading frees the backlog and resets the limit
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while f.state.handler_errors.load(Ordering::Relaxed) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the server never closed the connection"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // what the server queued before it gave up is still readable;
    // after it, the connection ends
    stuck
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = vec![0u8; 1 << 16];
    let mut got = 0usize;
    loop {
        match stuck.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(e) => panic!("the server kept the connection: {e}"),
        }
        // a live connection streams on as soon as it is read
        assert!(got < 32 << 20, "the server kept the connection");
    }
}
