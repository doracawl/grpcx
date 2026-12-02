// The per-connection task of a WebTransport server.

use super::{WtConn, WtHandler};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use core::time::Duration;

/// Per-connection task: datagrams in from the router's inbox,
/// replies straight out on the shared socket. Parks between
/// rounds until a datagram, a wake from the handler's calls, or
/// the next QUIC timer. A connection that started no call
/// `first_call` after its accept is closed, by a deadline of its
/// next park.
pub(crate) async fn drive_wt_conn<H: WtHandler>(
    mut c: WtConn<H>,
    a: crate::quic_router::Accepted,
    first_call: Option<Duration>,
) {
    let send = |outs: Vec<Vec<u8>>| {
        for out in outs {
            // best effort: QUIC loss recovery owns a drop
            let _ = a.sock.send_to(&out, a.peer);
        }
    };
    let wake = alloc::sync::Arc::new(grpcx_rt::Notify::new());
    c.cx = Some(crate::stream::ConnCtx {
        rt: a.rt.clone(),
        wake: alloc::sync::Arc::clone(&wake),
        peer: crate::Peer {
            addr: Some(a.peer),
            ..crate::Peer::default()
        },
    });
    let mut next: Option<Vec<u8>> = None;
    loop {
        // what is left until the first call has to have started
        let left = first_call
            .filter(|_| !c.called)
            .map(|d| d.saturating_sub(c.epoch.elapsed()));
        if a.stop.load(Ordering::Relaxed) || left == Some(Duration::ZERO) {
            c.close();
            if let Ok(outs) = c.pump(None) {
                send(outs);
            }
            return;
        }
        let mut progressed = false;
        while let Some(dg) = next.take().or_else(|| a.rx.try_recv().ok()) {
            if a.is_dropped() {
                return;
            }
            progressed = true;
            let Ok(outs) = c.pump(Some(&dg)) else { return };
            send(outs);
        }
        match c.service() {
            Ok(true) => {}
            _ => return,
        }
        let Ok(outs) = c.pump(None) else { return };
        progressed |= !outs.is_empty();
        send(outs);
        if progressed {
            grpcx_rt::yield_now().await;
            continue;
        }
        let now_us = c.epoch.elapsed().as_micros() as u64;
        let timer = crate::quic_router::wait_until(c.conn.next_deadline_us(), now_us);
        let left = left.filter(|_| !c.called);
        let wait = timer.into_iter().chain(left).min();
        match crate::quic_router::park(&a.rx, &wake, wait, &a.wakeups).await {
            // inbox closed: the router is stopping (stop is set
            // first) or dropped this connection
            None if a.stop.load(Ordering::Relaxed) => next = None,
            None => return,
            Some(dg) => next = dg,
        }
    }
}
