// UDP router for QUIC servers (`listen_h3`, `listen_wt`).
//
// One socket, many connections, demultiplexed by destination
// connection id (RFC 9000 §5.2), not by peer address: one
// address can carry several connections. A long-header packet
// names its id explicitly; a short-header packet carries one of
// ours, whose length is fixed at `LOCAL_CID_LEN`. A new
// connection starts only on a client Initial in a datagram of
// at least 1200 bytes (RFC 9000 §14.1); it is reachable by the
// client's original id and by the id we picked until its task
// ends, and the task tells the router so. Connections do not
// migrate: a connection's replies go to the address of its
// first datagram, though packets for its ids are taken from
// any address.
//
// A client Initial's source address is the sender's claim. A
// connection's address counts as validated once a datagram
// arrives for the id we picked: only a client that got our
// first flight at that address knows it (RFC 9000 §8.1, the id
// carries 64 random bits). The server's admission check runs
// then, not at the Initial, so a flood of Initials with forged
// addresses never reaches it; until then a connection is one of
// at most `MAX_UNVALIDATED`, the oldest dropped for a new one.
//
// What that flood can still do is keep real clients out: see
// `MAX_UNVALIDATED`.

use crate::RpcError;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use grpcx_quic::{ConnectionId, LOCAL_CID_LEN};
use std::sync::Mutex;

/// Connections with a validated address past which a router drops
/// Initials until connections end. The unvalidated ones are not
/// counted here, so forged Initials cannot use these places up; the
/// router holds at most this many and `MAX_UNVALIDATED` together.
const MAX_CONNECTIONS: usize = 4096;
/// Connections whose address is not validated yet, at most: past
/// it the oldest is dropped for the new one. A real client loses
/// its place when this many newer Initials arrive before its
/// answer does, so forged ones keep new clients out once they come
/// faster than about `MAX_UNVALIDATED` per round trip plus the
/// time its task waits to run (about 10000 a second at 100 ms).
/// Connections already validated are not touched. The remedy, if
/// that is ever needed, is a stateless Retry (RFC 9000 §8.1.2),
/// which validates the address before anything is kept for it.
const MAX_UNVALIDATED: usize = 1024;
/// Tasks of connections no longer in the table that have not ended
/// yet, at most; past it the router drops Initials. A dropped
/// connection's task ends as soon as it runs, but a flood can drop
/// connections faster than the runtime gets to their tasks, and
/// each holds a connection's state until then. With it a router has
/// at most `MAX_CONNECTIONS + 2 * MAX_UNVALIDATED` connection tasks.
const MAX_LEAVING: usize = MAX_UNVALIDATED;
/// Datagrams read before the router looks at its ended connections
/// and its stop flag again: a socket that is never empty must not
/// keep ended connections, and what the admission check counts for
/// them, in the table.
const ROUND: usize = 256;
/// Datagrams queued per connection before the router drops
/// (QUIC loss recovery owns a drop).
const INBOX_DEPTH: usize = 256;
const MIN_INITIAL_DATAGRAM: usize = 1200;
/// Longest the router parks on a quiet socket: datagrams wake
/// it at once, so this bounds only stop-flag latency and how
/// soon ended connections leave the table.
const PARK: core::time::Duration = core::time::Duration::from_millis(100);
/// Router counters, for tests and diagnostics.
#[derive(Default)]
pub(crate) struct RouterStats {
    /// Connections with a live table entry.
    pub(crate) conns: AtomicUsize,
    /// Connection ids routed (two per connection).
    pub(crate) routes: AtomicUsize,
    /// Connections whose address is not validated yet.
    pub(crate) unvalidated: AtomicUsize,
    /// Times a connection task woke from a park, all tasks.
    pub(crate) wakeups: Arc<AtomicU64>,
}

/// Everything a connection task needs: its inbox, the listener's
/// socket to reply on, the peer, and the id picked for it. The
/// socket is shared, not cloned: a file descriptor per connection
/// would let a flood of Initials use up the process's.
pub(crate) struct Accepted {
    pub(crate) rx: grpcx_rt::Receiver<Vec<u8>>,
    pub(crate) sock: Arc<std::net::UdpSocket>,
    pub(crate) peer: core::net::SocketAddr,
    pub(crate) cid: ConnectionId,
    pub(crate) stop: Arc<AtomicBool>,
    /// Set when the connection leaves the table. The inbox closes
    /// then too, but still hands out what is queued in it.
    pub(crate) dropped: Arc<AtomicBool>,
    pub(crate) rt: grpcx_rt::RtHandle,
    pub(crate) wakeups: Arc<AtomicU64>,
}

impl Accepted {
    /// The router dropped this connection: its task is to end
    /// without a word, above all without running the handshake.
    pub(crate) fn is_dropped(&self) -> bool {
        self.dropped.load(Ordering::Acquire)
    }
}

/// Tells the router its connection's task ended, however it ended.
struct Ending {
    id: u64,
    ended: Arc<Mutex<Vec<u64>>>,
    _running: crate::live_tasks::Running,
}

impl Drop for Ending {
    fn drop(&mut self) {
        self.ended.lock().expect("ended list").push(self.id);
    }
}

/// The routing key of a datagram's first packet, and whether
/// it is a client Initial that may open a connection.
pub(crate) fn route_key(dg: &[u8]) -> Option<(ConnectionId, bool)> {
    let first = *dg.first()?;
    let (id, initial) = if first & 0x80 != 0 {
        let len = *dg.get(5)? as usize;
        let id = dg.get(6..6 + len)?;
        let initial = (first >> 4) & 0x03 == 0 && dg.get(1..5)? == [0, 0, 0, 1];
        (id, initial)
    } else {
        (dg.get(1..1 + LOCAL_CID_LEN)?, false)
    };
    if id.len() > 20 {
        return None;
    }
    let mut bytes = [0u8; 20];
    bytes[..id.len()].copy_from_slice(id);
    Some((
        ConnectionId {
            bytes,
            len: id.len() as u8,
        },
        initial,
    ))
}

/// Route datagrams arriving on `sock` until `stop` flips true.
/// `start` turns a new connection into its task (or `None` to
/// refuse it); tasks run on a `grpcx_rt::Runtime`. `admit` (the
/// server's check) sees a connection's peer address once it is
/// validated and may refuse it then: the connection is dropped.
/// Task wakeups count into `wakeups`.
pub(crate) fn serve<F, Fut>(
    sock: std::net::UdpSocket,
    stop: &AtomicBool,
    wakeups: &Arc<AtomicU64>,
    admit: Option<&crate::AdmitFn>,
    start: F,
) -> Result<(), RpcError>
where
    F: FnMut(Accepted) -> Option<Fut>,
    Fut: Future<Output = ()> + Send + 'static,
{
    let stats = RouterStats {
        wakeups: Arc::clone(wakeups),
        ..RouterStats::default()
    };
    serve_with(sock, stop, &stats, admit, start)
}

pub(crate) fn bind_udp(addr: &str) -> Result<std::net::UdpSocket, RpcError> {
    std::net::UdpSocket::bind(addr).map_err(|_| RpcError::Transport("udp: bind failed"))
}

pub(crate) fn serve_with<F, Fut>(
    sock: std::net::UdpSocket,
    stop: &AtomicBool,
    stats: &RouterStats,
    admit: Option<&crate::AdmitFn>,
    mut start: F,
) -> Result<(), RpcError>
where
    F: FnMut(Accepted) -> Option<Fut>,
    Fut: Future<Output = ()> + Send + 'static,
{
    sock.set_nonblocking(true)
        .map_err(|_| RpcError::Transport("udp: nonblocking failed"))?;
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 8);
    let rt = grpcx_rt::Runtime::new(workers)
        .map_err(|_| RpcError::Transport("rt: runtime init failed"))?;
    let task_stop = Arc::new(AtomicBool::new(false));
    let live = Arc::new(crate::live_tasks::LiveTasks::default());
    let ended: Arc<Mutex<Vec<u64>>> = Arc::default();
    let sock = Arc::new(sock);
    let mut table = Table::new(MAX_UNVALIDATED);
    let mut buf = vec![0u8; 65535];
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    ))]
    let mut parker: Option<crate::transport_common::FdParker> = None;

    while !stop.load(Ordering::Relaxed) {
        for n in core::mem::take(&mut *ended.lock().expect("ended list")) {
            table.remove(n);
        }
        let mut progressed = false;
        for _ in 0..ROUND {
            let (n, from) = match sock.recv_from(&mut buf) {
                Ok(r) => r,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    task_stop.store(true, Ordering::Relaxed);
                    return Err(RpcError::Transport("udp: recv failed"));
                }
            };
            progressed = true;
            let dg = &buf[..n];
            let Some((key, initial)) = route_key(dg) else {
                continue;
            };
            if table.deliver(&key, dg, admit)
                || !initial
                || n < MIN_INITIAL_DATAGRAM
                || table.validated() >= MAX_CONNECTIONS
                || live.count().saturating_sub(table.conns()) >= MAX_LEAVING
            {
                continue;
            }
            let cid =
                grpcx_quic::random_cid().map_err(|_| RpcError::Transport("quic: no randomness"))?;
            let (tx, rx) = grpcx_rt::channel(INBOX_DEPTH);
            let dropped = Arc::new(AtomicBool::new(false));
            let accepted = Accepted {
                rx,
                sock: Arc::clone(&sock),
                peer: from,
                cid,
                stop: Arc::clone(&task_stop),
                dropped: Arc::clone(&dropped),
                rt: rt.handle(),
                wakeups: Arc::clone(&stats.wakeups),
            };
            let Some(fut) = start(accepted) else {
                continue;
            };
            let _ = tx.try_send(dg.to_vec());
            let ending = Ending {
                id: table.insert([key, cid], from, tx, dropped),
                ended: Arc::clone(&ended),
                _running: live.enter(),
            };
            rt.spawn(async move {
                let _ending = ending;
                fut.await;
            });
        }
        stats.conns.store(table.conns(), Ordering::Relaxed);
        stats.routes.store(table.routes(), Ordering::Relaxed);
        stats
            .unvalidated
            .store(table.unvalidated(), Ordering::Relaxed);
        if !progressed {
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd"
            ))]
            {
                use std::os::fd::AsRawFd;
                if parker.is_none() {
                    parker = Some(crate::transport_common::FdParker::new(sock.as_raw_fd())?);
                }
                if let Some(p) = parker.as_mut() {
                    p.park(PARK)?;
                }
            }
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd"
            )))]
            std::thread::yield_now();
        }
    }

    // Wind down: drop the inboxes so parked tasks see the
    // disconnect, then give them a bounded grace period.
    task_stop.store(true, Ordering::Relaxed);
    drop(table);
    live.wait_idle(core::time::Duration::from_secs(2));
    Ok(())
}

#[path = "quic_table.rs"]
mod table;
use table::Table;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_come_from_the_destination_id() {
        let mut long = vec![0xc0, 0, 0, 0, 1, 8];
        long.extend_from_slice(&[9; 8]);
        long.extend_from_slice(&[0, 0]);
        let (k, initial) = route_key(&long).unwrap();
        assert_eq!(&k.bytes[..k.len as usize], &[9; 8]);
        assert!(initial);
        // a Handshake packet is not an Initial
        long[0] = 0xe0;
        assert!(!route_key(&long).unwrap().1);
        // another version is not an Initial we accept
        long[0] = 0xc0;
        long[4] = 2;
        assert!(!route_key(&long).unwrap().1);
        let mut short = vec![0x40];
        short.extend_from_slice(&[7; LOCAL_CID_LEN]);
        short.push(0);
        let (k, initial) = route_key(&short).unwrap();
        assert_eq!(&k.bytes[..k.len as usize], &[7; LOCAL_CID_LEN]);
        assert!(!initial);
    }

    #[test]
    fn hostile_headers_have_no_key() {
        assert!(route_key(&[]).is_none());
        assert!(route_key(&[0x40, 1, 2]).is_none());
        assert!(route_key(&[0xc0, 0, 0, 0, 1]).is_none());
        assert!(route_key(&[0xc0, 0, 0, 0, 1, 8, 1, 2]).is_none());
        let mut over = vec![0xc0, 0, 0, 0, 1, 21];
        over.extend_from_slice(&[0; 21]);
        assert!(route_key(&over).is_none());
    }
}

#[path = "quic_park.rs"]
mod park;
pub(crate) use park::{park, wait_until};

#[cfg(all(test, feature = "transport-wt"))]
#[path = "quic_router_tests.rs"]
mod wt_tests;

#[cfg(all(test, feature = "transport-wt"))]
#[path = "quic_flood_tests.rs"]
mod flood_tests;
