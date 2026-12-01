// `listen_h3`: the per-connection driver task and the server
// entry on the shared QUIC router.

use crate::transport_h3::ServerConn;
use crate::{RpcError, Server};
use grpcx_crypto::TlsConfig;

/// Per-connection driver task: mirror of `drive_tcp_conn`
/// with the router's inbox channel in place of a per-conn
/// fd. Owns the session + a cloned socket (concurrent
/// `send_to` on a shared UDP fd is kernel-safe); replies
/// go straight out — the router only ever reads.
/// Exits on conn error: one bad conn kills its task, not
/// the server (the TCP-serve lesson).
pub(crate) async fn drive_h3_conn(
    mut conn: ServerConn,
    rx: grpcx_rt::Receiver<alloc::vec::Vec<u8>>,
    sock: std::net::UdpSocket,
    peer: core::net::SocketAddr,
    server: crate::Server,
    stop: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
) {
    use core::sync::atomic::Ordering;
    let mut idle = 0u32;
    // Passive idle GC — see drive_tcp_conn: checked after the
    // drain and refreshed by a served call.
    let max_idle = server.max_connection_idle();
    let mut last_active = std::time::Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let mut progressed = false;
        while let Ok(dg) = rx.try_recv() {
            progressed = true;
            last_active = std::time::Instant::now();
            let Ok(outs) = conn.pump(Some(&dg)) else {
                return;
            };
            for out in outs {
                // Best-effort, exactly like the previous
                // single-thread loop — a dropped reply is
                // QUIC loss recovery's job.
                let _ = sock.send_to(&out, peer);
            }
        }
        match conn.dispatch(&server) {
            Ok(0) => {}
            Ok(_) => last_active = std::time::Instant::now(),
            Err(_) => return,
        }
        if max_idle.is_some_and(|budget| last_active.elapsed() > budget) {
            return; // reaped — router removes the inbox on Closed
        }
        let Ok(outs) = conn.pump(None) else {
            return;
        };
        for out in outs {
            progressed = true;
            let _ = sock.send_to(&out, peer);
        }
        if progressed {
            idle = 0;
        } else if idle < 4 {
            idle += 1;
            grpcx_rt::yield_now().await;
        } else {
            // Park on the inbox until the next QUIC timer
            // (PTO / keepalive / deadlines run off pump(None)).
            match grpcx_rt::timeout(conn.park_hint(), rx.recv()).await {
                Ok(Some(dg)) => {
                    last_active = std::time::Instant::now();
                    let Ok(outs) = conn.pump(Some(&dg)) else {
                        return;
                    };
                    for out in outs {
                        let _ = sock.send_to(&out, peer);
                    }
                    idle = 0;
                }
                // Router dropped the sender — shutdown.
                Ok(None) => return,
                Err(_) => {}
            }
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
        crate::quic_router::serve(addr, stop, |a| {
            let conn = self.accept_h3_with_cid(tls, a.cid).ok()?;
            let server = self.clone();
            Some(drive_h3_conn(conn, a.rx, a.sock, a.peer, server, a.stop))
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
