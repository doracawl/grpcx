//! One-shot fd readiness on the multi-thread runtime: the waiter
//! table the driver fires from, and the leaf calls `Readable`
//! makes when polled on a worker.

use alloc::collections::BTreeMap;
use core::task::Waker;
use grpcx_io::{Interest, RawFd, SourceFd, Token};

use super::MT_CURRENT;

pub(super) struct IoEntry {
    pub(super) fd: RawFd,
    pub(super) waker: Waker,
}

pub(super) struct IoWaiters {
    next: usize,
    pub(super) map: BTreeMap<usize, IoEntry>,
}

impl IoWaiters {
    pub(super) fn new() -> Self {
        Self {
            next: 0,
            map: BTreeMap::new(),
        }
    }

    fn alloc(&mut self) -> usize {
        let token = self.next;
        self.next = self.next.wrapping_add(1);
        token
    }
}

/// Register `fd` for one-shot `interest` on the current worker's
/// runtime. Returns the token, or `None` to fall back to the
/// current-thread runtime.
pub(crate) fn register_ready_mt(fd: RawFd, interest: Interest, waker: Waker) -> Option<usize> {
    MT_CURRENT.with(|c| {
        let cur = c.borrow();
        let cur = cur.as_ref()?;
        let mut io = cur.shared.io.lock().unwrap();
        let token = io.alloc();
        let mut source = SourceFd::new(fd);
        cur.shared
            .registry
            .register(&mut source, Token(token), interest)
            .expect("grpcx-rt: reactor register failed");
        io.map.insert(token, IoEntry { fd, waker });
        drop(io);
        // interrupt the driver so it re-polls with the new fd registered
        let _ = cur.shared.driver_unparker.wake();
        Some(token)
    })
}

/// Refresh the waker for a pending registration. `Some(true)` if
/// still pending, `Some(false)` if it already fired (one-shot
/// deregistered), `None` if no multi-thread runtime is current.
pub(crate) fn refresh_ready_mt(token: usize, waker: Waker) -> Option<bool> {
    MT_CURRENT.with(|c| {
        let cur = c.borrow();
        let cur = cur.as_ref()?;
        let mut io = cur.shared.io.lock().unwrap();
        match io.map.get_mut(&token) {
            Some(entry) => {
                entry.waker = waker;
                Some(true)
            }
            None => Some(false),
        }
    })
}

/// Deregister a still-pending registration (on drop).
pub(crate) fn deregister_ready_mt(token: usize, fd: RawFd) {
    let _ = MT_CURRENT.try_with(|c| {
        let cur = c.borrow();
        if let Some(cur) = cur.as_ref() {
            let mut io = cur.shared.io.lock().unwrap();
            if io.map.remove(&token).is_some() {
                let mut source = SourceFd::new(fd);
                let _ = cur.shared.registry.deregister(&mut source);
            }
        }
    });
}
