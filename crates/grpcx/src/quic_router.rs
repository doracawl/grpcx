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

use crate::RpcError;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use grpcx_quic::{ConnectionId, LOCAL_CID_LEN};
use std::collections::HashMap;
use std::sync::Mutex;

/// Live connections one router serves at most; Initials past
/// it are dropped until connections end.
const MAX_CONNECTIONS: usize = 4096;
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
    /// Times a connection task woke from a park, all tasks.
    pub(crate) wakeups: Arc<AtomicU64>,
}

/// Everything a connection task needs: its inbox, a socket
/// handle to reply on, the peer, and the id picked for it.
pub(crate) struct Accepted {
    pub(crate) rx: grpcx_rt::Receiver<Vec<u8>>,
    pub(crate) sock: std::net::UdpSocket,
    pub(crate) peer: core::net::SocketAddr,
    pub(crate) cid: ConnectionId,
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) rt: grpcx_rt::RtHandle,
    pub(crate) wakeups: Arc<AtomicU64>,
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
/// `admit` (the server's check) may refuse a new connection by its
/// peer address before anything is made for it; `start` turns an
/// admitted one into its task (or `None` to refuse it); tasks run
/// on a `grpcx_rt::Runtime`. Task wakeups count into `wakeups`.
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
    let mut table = Table::default();
    let mut buf = vec![0u8; 65535];
    #[cfg(any(
        target_os = "linux",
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
        loop {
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
            if table.deliver(&key, dg)
                || !initial
                || n < MIN_INITIAL_DATAGRAM
                || table.conns >= MAX_CONNECTIONS
            {
                continue;
            }
            let admitted = match admit.map(|admit| admit(from)) {
                Some(None) => continue,
                Some(Some(a)) => Some(a),
                None => None,
            };
            let cid =
                grpcx_quic::random_cid().map_err(|_| RpcError::Transport("quic: no randomness"))?;
            let (tx, rx) = grpcx_rt::channel(INBOX_DEPTH);
            let accepted = Accepted {
                rx,
                sock: sock
                    .try_clone()
                    .map_err(|_| RpcError::Transport("udp: clone failed"))?,
                peer: from,
                cid,
                stop: Arc::clone(&task_stop),
                rt: rt.handle(),
                wakeups: Arc::clone(&stats.wakeups),
            };
            let Some(fut) = start(accepted) else {
                continue;
            };
            let _ = tx.try_send(dg.to_vec());
            let id = table.insert([key, cid], tx);
            let (live, ended) = (Arc::clone(&live), Arc::clone(&ended));
            live.enter();
            rt.spawn(async move {
                fut.await;
                drop(admitted);
                ended.lock().expect("ended list").push(id);
                live.exit();
            });
        }
        stats.conns.store(table.conns, Ordering::Relaxed);
        stats.routes.store(table.by_id.len(), Ordering::Relaxed);
        if !progressed {
            #[cfg(any(
                target_os = "linux",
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

/// Connection id → inbox. Each connection holds two ids; both
/// go when its task reports the end (or a send finds the inbox
/// closed first).
#[derive(Default)]
struct Table {
    by_id: HashMap<ConnectionId, (u64, grpcx_rt::Sender<Vec<u8>>)>,
    next: u64,
    conns: usize,
}

impl Table {
    fn insert(&mut self, keys: [ConnectionId; 2], tx: grpcx_rt::Sender<Vec<u8>>) -> u64 {
        let n = self.next;
        self.next += 1;
        self.conns += 1;
        for k in keys {
            self.by_id.insert(k, (n, tx.clone()));
        }
        n
    }

    /// Drop connection `n`'s ids (and its inbox with any queued
    /// datagrams).
    fn remove(&mut self, n: u64) {
        let before = self.by_id.len();
        self.by_id.retain(|_, v| v.0 != n);
        if self.by_id.len() < before {
            self.conns -= 1;
        }
    }

    /// `true` when the datagram belongs to a live connection
    /// (queued, or dropped on a full inbox).
    fn deliver(&mut self, key: &ConnectionId, dg: &[u8]) -> bool {
        let Some((n, tx)) = self.by_id.get(key) else {
            return false;
        };
        match tx.try_send(dg.to_vec()) {
            Ok(()) | Err(grpcx_rt::TrySendError::Full(_)) => true,
            Err(grpcx_rt::TrySendError::Closed(_)) => {
                let n = *n;
                self.remove(n);
                false
            }
        }
    }
}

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

    #[test]
    fn a_closed_inbox_releases_both_ids() {
        let mut t = Table::default();
        let id = |b: u8| ConnectionId {
            bytes: [b; 20],
            len: 8,
        };
        let (tx, rx) = grpcx_rt::channel(1);
        t.insert([id(1), id(2)], tx);
        assert!(t.deliver(&id(2), b"x"));
        assert!(t.deliver(&id(1), b"y")); // full inbox: dropped, still routed
        drop(rx);
        assert!(!t.deliver(&id(1), b"z"));
        assert!(t.by_id.is_empty());
        assert_eq!(t.conns, 0);
        assert!(!t.deliver(&id(2), b"z"));
    }
}

#[path = "quic_park.rs"]
mod park;
pub(crate) use park::{park, wait_until};

#[cfg(all(test, feature = "transport-wt"))]
#[path = "quic_router_tests.rs"]
mod wt_tests;
