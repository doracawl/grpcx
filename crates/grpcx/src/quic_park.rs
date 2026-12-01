// How a QUIC connection task parks between rounds.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// How long a connection task may park: until its next QUIC
/// timer (µs on its pump clock), at least 1 ms; `None` without
/// a timer. Datagrams, the application and shutdown (the inbox
/// closes) wake it earlier.
pub(crate) fn wait_until(
    next_deadline_us: Option<u64>,
    now_us: u64,
) -> Option<core::time::Duration> {
    let us = next_deadline_us?.saturating_sub(now_us).max(1_000);
    Some(core::time::Duration::from_micros(us))
}

/// Park until a datagram arrives, `wake` fires, or `wait`
/// passes. `Some(Some(dg))` carries a datagram, `Some(None)` is
/// a wake or timeout, `None` means the inbox closed.
pub(crate) async fn park(
    rx: &grpcx_rt::Receiver<Vec<u8>>,
    wake: &grpcx_rt::Notify,
    wait: Option<core::time::Duration>,
    wakeups: &AtomicU64,
) -> Option<Option<Vec<u8>>> {
    let either = grpcx_rt::race(rx.recv(), wake.notified());
    let r = match wait {
        Some(d) => grpcx_rt::timeout(d, either).await.ok(),
        None => Some(either.await),
    };
    wakeups.fetch_add(1, Ordering::Relaxed);
    match r {
        Some(grpcx_rt::Either::Left(None)) => None,
        Some(grpcx_rt::Either::Left(Some(dg))) => Some(Some(dg)),
        _ => Some(None),
    }
}
