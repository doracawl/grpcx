// The serve task's own deadlines, against a peer whose behaviour the
// test fixes exactly.

use super::{TaskCtx, drive_tcp_conn};
use crate::RpcError;
use crate::transport_common::{DatagramTransport, TcpServeConn};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;
use std::time::Instant;

/// A peer that sends without pause and takes none of the bytes
/// queued for it.
struct SendsOnly {
    backlog: usize,
}

impl DatagramTransport for SendsOnly {
    fn send(&mut self, d: &[u8]) -> Result<(), RpcError> {
        self.send_queued(d)
    }
    fn send_queued(&mut self, d: &[u8]) -> Result<(), RpcError> {
        self.backlog += d.len();
        Ok(())
    }
    fn recv(&mut self) -> Result<Option<Vec<u8>>, RpcError> {
        Ok(Some(alloc::vec![0u8; 1024]))
    }
    fn flush(&mut self) -> Result<usize, RpcError> {
        Ok(self.backlog)
    }
}

/// A connection that has queued its Close and drops what it reads.
struct Closed;

impl TcpServeConn for Closed {
    fn pump(&mut self, _incoming: Option<&[u8]>) -> Result<Vec<Vec<u8>>, RpcError> {
        Ok(Vec::new())
    }
    fn dispatch(&mut self, _server: &crate::Server) -> Result<usize, RpcError> {
        Ok(0)
    }
    fn closing(&self) -> bool {
        true
    }
}

/// A Close behind a backlog below the limit that the peer never
/// takes, while the peer keeps sending: the task ends about 1 s after
/// the close began, not when the server stops.
#[test]
fn a_closing_connection_ends_though_its_peer_only_sends() {
    let rt = grpcx_rt::Runtime::new(1).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let task = TaskCtx {
        stop: Arc::clone(&stop),
        wake: Arc::new(grpcx_rt::Notify::new()),
        wakeups: Arc::new(AtomicU64::new(0)),
        #[cfg(feature = "transport-ws-mux")]
        rt: rt.handle(),
        #[cfg(feature = "transport-ws-mux")]
        peer: ([127, 0, 0, 1], 9).into(),
    };
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&sock);
    let t = SendsOnly { backlog: 4096 };
    // a task that never ends on its own is stopped after 5 s
    let (done, ended) = std::sync::mpsc::channel::<()>();
    let backstop = Arc::clone(&stop);
    let timer = std::thread::spawn(move || {
        if ended.recv_timeout(Duration::from_secs(5)).is_err() {
            backstop.store(true, Ordering::Relaxed);
        }
    });
    let t0 = Instant::now();
    rt.block_on(drive_tcp_conn(t, Closed, fd, crate::Server::new(), task));
    let took = t0.elapsed();
    let _ = done.send(());
    timer.join().unwrap();
    assert!(took < Duration::from_secs(3), "ended after {took:?}");
}

/// A peer that reads nothing behind a full backlog, whose socket
/// takes one last piece while the task is parked on the stall
/// deadline (a kernel buffer opening a little).
struct TakesOnceWhileParked {
    backlog: usize,
    flushes: u32,
}

impl DatagramTransport for TakesOnceWhileParked {
    fn send(&mut self, d: &[u8]) -> Result<(), RpcError> {
        self.send_queued(d)
    }
    fn send_queued(&mut self, d: &[u8]) -> Result<(), RpcError> {
        self.backlog += d.len();
        Ok(())
    }
    fn recv(&mut self) -> Result<Option<Vec<u8>>, RpcError> {
        Ok(None)
    }
    fn flush(&mut self) -> Result<usize, RpcError> {
        self.flushes += 1;
        if self.flushes == 2 {
            self.backlog -= 64 * 1024;
        }
        Ok(self.backlog)
    }
}

/// An open connection that has nothing more to send or read.
struct Quiet;

impl TcpServeConn for Quiet {
    fn pump(&mut self, _incoming: Option<&[u8]>) -> Result<Vec<Vec<u8>>, RpcError> {
        Ok(Vec::new())
    }
    fn dispatch(&mut self, _server: &crate::Server) -> Result<usize, RpcError> {
        Ok(0)
    }
}

/// Bytes the socket took while the task was parked restart the
/// stall clock; the backlog is still full and the peer takes
/// nothing more, so the task must park with the restarted deadline
/// and end, instead of waiting for a socket that never wakes it.
#[test]
fn a_full_backlog_that_shrank_while_parked_still_stalls_out() {
    let rt = grpcx_rt::Runtime::new(1).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(grpcx_rt::Notify::new());
    let task = TaskCtx {
        stop: Arc::clone(&stop),
        wake: Arc::clone(&wake),
        wakeups: Arc::new(AtomicU64::new(0)),
        #[cfg(feature = "transport-ws-mux")]
        rt: rt.handle(),
        #[cfg(feature = "transport-ws-mux")]
        peer: ([127, 0, 0, 1], 9).into(),
    };
    // the read end of a pipe nobody writes: never readable, never
    // writable, so only a deadline can wake the task
    let (r, _w) = std::io::pipe().unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&r);
    let t = TakesOnceWhileParked {
        backlog: 2 << 20,
        flushes: 0,
    };
    let mut server = crate::Server::new();
    server.set_max_send_stall(Duration::from_millis(200));
    // a task parked for good is stopped by this backstop instead
    let (done, ended) = std::sync::mpsc::channel::<()>();
    let backstop = Arc::clone(&stop);
    let timer = std::thread::spawn(move || {
        let hung = ended.recv_timeout(Duration::from_secs(10)).is_err();
        if hung {
            backstop.store(true, Ordering::Relaxed);
            wake.notify();
        }
        hung
    });
    rt.block_on(drive_tcp_conn(t, Quiet, fd, server, task));
    let _ = done.send(());
    assert!(!timer.join().unwrap(), "the task parked with no deadline");
}
