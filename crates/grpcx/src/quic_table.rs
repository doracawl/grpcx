// The router's connections: their two ids, inboxes, peers, and
// whether their address is validated.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use grpcx_quic::ConnectionId;
use std::collections::HashMap;

struct Conn {
    tx: grpcx_rt::Sender<Vec<u8>>,
    /// The client's original id and the one we picked.
    ids: [ConnectionId; 2],
    peer: core::net::SocketAddr,
    validated: bool,
    /// Tells its task that it left the table.
    dropped: Arc<AtomicBool>,
    /// What the admission check kept for it, dropped with it.
    _admitted: Option<crate::Admitted>,
}

/// Connection id → connection. Each connection holds two ids;
/// both go when its task reports the end, a send finds the inbox
/// closed, the admission check refuses it, or it is the oldest
/// unvalidated one when a new one needs the place.
pub(super) struct Table {
    by_id: HashMap<ConnectionId, u64>,
    conns: HashMap<u64, Conn>,
    next: u64,
    /// Unvalidated connections, oldest first; holds ids of
    /// connections since validated or gone until it is compacted.
    queue: VecDeque<u64>,
    unvalidated: usize,
    max_unvalidated: usize,
}

impl Table {
    pub(super) fn new(max_unvalidated: usize) -> Self {
        Self {
            by_id: HashMap::new(),
            conns: HashMap::new(),
            next: 0,
            queue: VecDeque::new(),
            unvalidated: 0,
            max_unvalidated,
        }
    }

    pub(super) fn conns(&self) -> usize {
        self.conns.len()
    }

    pub(super) fn validated(&self) -> usize {
        self.conns.len() - self.unvalidated
    }

    pub(super) fn routes(&self) -> usize {
        self.by_id.len()
    }

    pub(super) fn unvalidated(&self) -> usize {
        self.unvalidated
    }

    /// A new, unvalidated connection from `peer`, reached by `ids`
    /// (the client's original one and ours); the oldest unvalidated
    /// one goes if all their places are taken. `dropped` is set when
    /// the new one leaves the table.
    pub(super) fn insert(
        &mut self,
        ids: [ConnectionId; 2],
        peer: core::net::SocketAddr,
        tx: grpcx_rt::Sender<Vec<u8>>,
        dropped: Arc<AtomicBool>,
    ) -> u64 {
        while self.unvalidated >= self.max_unvalidated {
            let Some(old) = self.queue.pop_front() else {
                break;
            };
            if self.conns.get(&old).is_some_and(|c| !c.validated) {
                self.remove(old);
            }
        }
        let n = self.next;
        self.next += 1;
        for k in ids {
            self.by_id.insert(k, n);
        }
        let conn = Conn {
            tx,
            ids,
            peer,
            validated: false,
            dropped,
            _admitted: None,
        };
        self.conns.insert(n, conn);
        self.unvalidated += 1;
        self.queue.push_back(n);
        if self.queue.len() > 2 * self.max_unvalidated {
            let conns = &self.conns;
            self.queue
                .retain(|n| conns.get(n).is_some_and(|c| !c.validated));
        }
        n
    }

    /// Drop connection `n`'s ids, its inbox and what the admission
    /// check kept for it, and tell its task, which could otherwise
    /// still read the datagrams queued there.
    pub(super) fn remove(&mut self, n: u64) {
        let Some(c) = self.conns.remove(&n) else {
            return;
        };
        c.dropped.store(true, Ordering::Release);
        for k in &c.ids {
            if self.by_id.get(k) == Some(&n) {
                self.by_id.remove(k);
            }
        }
        if !c.validated {
            self.unvalidated -= 1;
        }
    }

    /// `true` when the datagram belongs to a live connection
    /// (queued, dropped on a full inbox, or dropped with its
    /// connection when the admission check refused it). The first
    /// datagram for the id we picked validates the connection's
    /// address and runs `admit` on it.
    pub(super) fn deliver(
        &mut self,
        key: &ConnectionId,
        dg: &[u8],
        admit: Option<&crate::AdmitFn>,
    ) -> bool {
        let Some(&n) = self.by_id.get(key) else {
            return false;
        };
        let Some(c) = self.conns.get_mut(&n) else {
            return false;
        };
        if !c.validated && *key == c.ids[1] {
            c.validated = true;
            match admit.map(|admit| admit(c.peer)) {
                Some(None) => {
                    self.unvalidated -= 1;
                    self.remove(n);
                    return true;
                }
                Some(a) => c._admitted = a,
                None => {}
            }
            self.unvalidated -= 1;
        }
        let Some(c) = self.conns.get(&n) else {
            return false;
        };
        match c.tx.try_send(dg.to_vec()) {
            Ok(()) | Err(grpcx_rt::TrySendError::Full(_)) => true,
            Err(grpcx_rt::TrySendError::Closed(_)) => {
                self.remove(n);
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    fn id(b: u8) -> ConnectionId {
        ConnectionId {
            bytes: [b; 20],
            len: 8,
        }
    }

    fn peer(port: u16) -> core::net::SocketAddr {
        ([192, 0, 2, 1], port).into()
    }

    fn flag() -> Arc<AtomicBool> {
        Arc::default()
    }

    #[test]
    fn a_closed_inbox_releases_both_ids() {
        let mut t = Table::new(8);
        let (tx, rx) = grpcx_rt::channel(1);
        t.insert([id(1), id(2)], peer(1), tx, flag());
        assert!(t.deliver(&id(2), b"x", None));
        assert!(t.deliver(&id(1), b"y", None)); // full inbox: dropped, still routed
        drop(rx);
        assert!(!t.deliver(&id(1), b"z", None));
        assert_eq!((t.routes(), t.conns(), t.unvalidated()), (0, 0, 0));
        assert!(!t.deliver(&id(2), b"z", None));
    }

    struct Live(Arc<AtomicUsize>);

    impl Drop for Live {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Datagrams for the client's own id never run the check; the
    /// first for ours does, once, with the first datagram's peer,
    /// and what it kept goes with the connection.
    #[test]
    fn the_check_runs_once_the_address_is_validated() {
        let asked = Arc::new(AtomicUsize::new(0));
        let live = Arc::new(AtomicUsize::new(0));
        let (q, l) = (Arc::clone(&asked), Arc::clone(&live));
        let admit = move |p: core::net::SocketAddr| -> Option<crate::Admitted> {
            assert_eq!(p, peer(7));
            q.fetch_add(1, Ordering::Relaxed);
            l.fetch_add(1, Ordering::Relaxed);
            Some(alloc::boxed::Box::new(Live(Arc::clone(&l))))
        };
        let mut t = Table::new(8);
        let (tx, _rx) = grpcx_rt::channel(16);
        let n = t.insert([id(1), id(2)], peer(7), tx, flag());
        for _ in 0..3 {
            assert!(t.deliver(&id(1), b"initial", Some(&admit)));
        }
        assert_eq!((asked.load(Ordering::Relaxed), t.unvalidated()), (0, 1));
        assert!(t.deliver(&id(2), b"handshake", Some(&admit)));
        assert!(t.deliver(&id(2), b"1-rtt", Some(&admit)));
        assert_eq!((asked.load(Ordering::Relaxed), t.unvalidated()), (1, 0));
        assert_eq!(t.validated(), 1);
        assert_eq!(live.load(Ordering::Relaxed), 1);
        t.remove(n);
        assert_eq!(
            live.load(Ordering::Relaxed),
            0,
            "dropped with the connection"
        );
    }

    #[test]
    fn a_refused_connection_is_dropped_when_it_validates() {
        let refuse = |_: core::net::SocketAddr| -> Option<crate::Admitted> { None };
        let mut t = Table::new(8);
        let (tx, rx) = grpcx_rt::channel(16);
        let dropped = flag();
        t.insert([id(1), id(2)], peer(1), tx, Arc::clone(&dropped));
        assert!(t.deliver(&id(2), b"handshake", Some(&refuse)));
        assert!(dropped.load(Ordering::Acquire), "its task is told");
        assert_eq!((t.routes(), t.conns(), t.unvalidated()), (0, 0, 0));
        assert!(rx.try_recv().is_err(), "nothing reached the task");
        assert!(!t.deliver(&id(2), b"more", Some(&refuse)));
    }

    /// At the cap the oldest unvalidated connection makes room;
    /// validated ones are never dropped for it.
    #[test]
    fn the_oldest_unvalidated_connection_makes_room() {
        let mut t = Table::new(2);
        let mut inboxes = Vec::new();
        let mut add = |t: &mut Table, b: u8| {
            let (tx, rx) = grpcx_rt::channel(16);
            inboxes.push(rx);
            t.insert([id(b), id(b + 100)], peer(b.into()), tx, flag())
        };
        add(&mut t, 1);
        assert!(t.deliver(&id(101), b"validated", None));
        add(&mut t, 2);
        add(&mut t, 3);
        assert_eq!((t.conns(), t.unvalidated()), (3, 2));
        add(&mut t, 4);
        assert_eq!((t.conns(), t.unvalidated()), (3, 2));
        assert!(!t.deliver(&id(102), b"x", None), "the oldest went");
        assert!(t.deliver(&id(101), b"x", None), "the validated one stays");
        assert!(t.deliver(&id(103), b"x", None) && t.deliver(&id(104), b"x", None));
        // many more forged Initials: the places turn over, the queue
        // stays bounded
        for b in 5..90u8 {
            add(&mut t, b);
        }
        assert_eq!(t.unvalidated(), 2);
        assert!(t.queue.len() <= 4, "{}", t.queue.len());
        assert!(t.deliver(&id(101), b"x", None));
    }
}
