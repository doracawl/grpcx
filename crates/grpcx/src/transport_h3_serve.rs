// `listen_h3`: the per-connection driver task and the server
// entry on the shared QUIC router.

use crate::transport_h3::ServerConn;
use crate::{RpcError, Server};
use grpcx_crypto::TlsConfig;

/// Per-connection driver task: datagrams in from the router's
/// inbox, replies straight out on the listener's shared socket
/// (concurrent `send_to` on one UDP fd is kernel-safe). Between rounds
/// it parks until a datagram, a streaming call's wake, or the
/// next QUIC timer; with none of those an idle connection does
/// not wake at all. Exits on conn error: one bad conn kills its
/// task, not the server.
pub(crate) async fn drive_h3_conn(
    mut conn: ServerConn,
    a: crate::quic_router::Accepted,
    server: crate::Server,
) {
    let wake = alloc::sync::Arc::new(grpcx_rt::Notify::new());
    conn.attach(crate::stream::ConnCtx {
        rt: a.rt.clone(),
        wake: alloc::sync::Arc::clone(&wake),
        peer: crate::Peer {
            addr: Some(a.peer),
            ..crate::Peer::default()
        },
    });
    // Passive idle GC — see drive_tcp_conn: checked after the
    // drain and refreshed by a served call.
    let max_idle = server.max_connection_idle();
    let mut last_active = std::time::Instant::now();
    // since when, and for how long, it may go without a call
    let mut first_call = server.first_call_within().map(|d| (last_active, d));
    let mut next: Option<alloc::vec::Vec<u8>> = None;
    loop {
        if a.stop.load(core::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let mut progressed = false;
        while let Some(dg) = next.take().or_else(|| a.rx.try_recv().ok()) {
            if a.is_dropped() {
                return;
            }
            progressed = true;
            last_active = std::time::Instant::now();
            let Ok(outs) = conn.pump(Some(&dg)) else {
                return;
            };
            for out in outs {
                // best effort: a dropped reply is QUIC loss
                // recovery's job
                let _ = a.sock.send_to(&out, a.peer);
            }
        }
        match conn.dispatch(&server) {
            Ok(0) => {}
            Ok(_) => {
                progressed = true;
                last_active = std::time::Instant::now();
                first_call = None;
            }
            Err(_) => return,
        }
        let mut wait = conn.next_wait();
        let idle = max_idle.map(|d| (last_active, d));
        for (since, limit) in idle.into_iter().chain(first_call) {
            let Some(left) = limit.checked_sub(since.elapsed()) else {
                return; // reaped: the router hears of it as the task ends
            };
            wait = Some(wait.map_or(left, |w| w.min(left)));
        }
        let Ok(outs) = conn.pump(None) else {
            return;
        };
        for out in outs {
            progressed = true;
            let _ = a.sock.send_to(&out, a.peer);
        }
        if progressed {
            // let handler tasks queued on this worker run
            grpcx_rt::yield_now().await;
            continue;
        }
        match crate::quic_router::park(&a.rx, &wake, wait, &a.wakeups).await {
            // the router dropped the inbox: shutdown or reaped
            None => return,
            Some(dg) => next = dg,
        }
    }
}

impl Server {
    /// Bind `addr` (UDP) and serve registered services
    /// until `stop` flips true — multi-core: the caller
    /// thread routes datagrams to connections by connection
    /// id; each connection runs as its own task on a
    /// `grpcx_rt::Runtime` (one slow handler does not stall
    /// — and one broken conn does not kill — the others).
    pub fn listen_h3_until(
        &self,
        addr: &str,
        tls: &TlsConfig,
        stop: &core::sync::atomic::AtomicBool,
    ) -> Result<(), RpcError> {
        self.listen_h3_on_until(crate::quic_router::bind_udp(addr)?, tls, stop)
    }

    /// [`listen_h3_until`](Self::listen_h3_until) on a socket the
    /// caller bound — bind port 0 and read `local_addr` first to
    /// know the address before serving. The socket is switched to
    /// nonblocking mode.
    pub fn listen_h3_on_until(
        &self,
        sock: std::net::UdpSocket,
        tls: &TlsConfig,
        stop: &core::sync::atomic::AtomicBool,
    ) -> Result<(), RpcError> {
        crate::quic_router::serve(sock, stop, self.wakeup_counter(), self.admit_fn(), |a| {
            let conn = self.accept_h3_with_cid(tls, a.cid).ok()?;
            Some(drive_h3_conn(conn, a, self.clone()))
        })
    }

    /// [`listen_h3_until`](Self::listen_h3_until) without
    /// a stop flag — serves forever (the tonic
    /// `serve(addr)` shape).
    pub fn listen_h3(&self, addr: &str, tls: &TlsConfig) -> Result<(), RpcError> {
        let stop = core::sync::atomic::AtomicBool::new(false);
        self.listen_h3_until(addr, tls, &stop)
    }
}
