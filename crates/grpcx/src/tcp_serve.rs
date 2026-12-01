// Shared TCP accept loop (h2c / tcp-mux / ws-mux servers).
//
// The listener stays on the calling thread; each accepted
// connection runs as a task on a work-stealing runtime. A
// connection task parks until its socket is readable, its
// streaming calls wake it, or a deadline of its own (idle
// reaping, link liveness) passes; a quiet connection with no
// deadline does not wake at all. Stopping the server notifies
// every task.

use super::{DatagramTransport, TcpTransport};
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
))]
use super::{FdParker, PARK_SLICE};
use crate::RpcError;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;
use grpcx_rt::Notify;

/// What the accept loop needs from one server-side
/// connection: bytes in/out + request dispatch.
pub(crate) trait TcpServeConn {
    fn pump(&mut self, incoming: Option<&[u8]>) -> Result<Vec<Vec<u8>>, RpcError>;
    fn dispatch(&mut self, server: &crate::Server) -> Result<usize, RpcError>;

    /// The serve loop's runtime and wake signal, for connections
    /// that run streaming calls.
    #[cfg(feature = "transport-ws-mux")]
    fn attach(&mut self, _cx: crate::stream::ConnCtx) {}

    /// How long the connection may park before it has to pump
    /// again (link-liveness timers); `None`: until traffic.
    fn next_wait(&self) -> Option<Duration> {
        None
    }
}

/// [`serve_tcp_until_with`] over a bare [`TcpTransport`]
/// (the h2c / tcp-mux shape).
pub(crate) fn serve_tcp_until<C: TcpServeConn + Send + 'static>(
    server: &crate::Server,
    addr: &str,
    stop: &AtomicBool,
    accept: impl Fn(&crate::Server) -> C,
) -> Result<(), RpcError> {
    serve_tcp_until_with(server, addr, stop, accept, TcpTransport::from_stream)
}

/// One connection's serve task: drain → pump → dispatch →
/// flush, then park (see the module notes). Peer errors end the
/// task — a client hanging up is lifecycle, not failure — and a
/// poisoned connection does not take the server down.
async fn drive_tcp_conn<C: TcpServeConn, T: DatagramTransport>(
    mut t: T,
    mut conn: C,
    fd: grpcx_io::RawFd,
    server: crate::Server,
    task: TaskCtx,
) {
    #[cfg(feature = "transport-ws-mux")]
    conn.attach(crate::stream::ConnCtx {
        rt: task.rt.clone(),
        wake: Arc::clone(&task.wake),
    });
    // Passive idle GC: reap once neither inbound bytes nor a
    // served call land within max_connection_idle; checked after
    // the drain, so queued bytes and handler time never count.
    let max_idle = server.max_connection_idle();
    let mut last_active = std::time::Instant::now();
    while !task.stop.load(Ordering::Relaxed) {
        let mut progressed = false;
        loop {
            match t.recv() {
                Ok(Some(chunk)) => {
                    progressed = true;
                    last_active = std::time::Instant::now();
                    let Ok(outs) = conn.pump(Some(&chunk)) else {
                        return;
                    };
                    for out in outs {
                        if t.send(&out).is_err() {
                            return;
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
        match conn.dispatch(&server) {
            Ok(0) => {}
            Ok(_) => {
                progressed = true;
                last_active = std::time::Instant::now();
            }
            Err(_) => return,
        }
        let mut wait = conn.next_wait();
        if let Some(budget) = max_idle {
            let Some(left) = budget.checked_sub(last_active.elapsed()) else {
                return; // reaped — task exits, conn drops
            };
            wait = Some(wait.map_or(left, |w| w.min(left)));
        }
        let Ok(outs) = conn.pump(None) else {
            return;
        };
        for out in outs {
            progressed = true;
            if t.send(&out).is_err() {
                return;
            }
        }
        if progressed {
            grpcx_rt::yield_now().await;
            continue;
        }
        let either = grpcx_rt::race(grpcx_rt::readable(fd), task.wake.notified());
        match wait {
            Some(d) => {
                let _ = grpcx_rt::timeout(d.max(Duration::from_millis(1)), either).await;
            }
            None => {
                either.await;
            }
        }
        task.wakeups.fetch_add(1, Ordering::Relaxed);
    }
}

/// What every connection task gets from the accept loop.
struct TaskCtx {
    stop: Arc<AtomicBool>,
    wake: Arc<Notify>,
    wakeups: Arc<AtomicU64>,
    #[cfg(feature = "transport-ws-mux")]
    rt: grpcx_rt::RtHandle,
}

/// Bind a TCP listener and serve until `stop` flips. `wrap`
/// builds the per-connection transport from the accepted stream
/// (bare TCP, or the TLS middleware); the connection fd is
/// taken from the stream BEFORE wrapping, so the
/// [`DatagramTransport`] seam needs no fd surface. Task
/// wakeups count into the server's
/// [`connection_wakeups`](crate::Server::connection_wakeups).
pub(crate) fn serve_tcp_until_with<C, T>(
    server: &crate::Server,
    addr: &str,
    stop: &AtomicBool,
    accept: impl Fn(&crate::Server) -> C,
    wrap: impl Fn(std::net::TcpStream) -> Result<T, RpcError>,
) -> Result<(), RpcError>
where
    C: TcpServeConn + Send + 'static,
    T: DatagramTransport + Send + 'static,
{
    use std::os::fd::AsRawFd;
    let wakeups = server.wakeup_counter();
    let listener =
        std::net::TcpListener::bind(addr).map_err(|_| RpcError::Transport("tcp: bind failed"))?;
    listener
        .set_nonblocking(true)
        .map_err(|_| RpcError::Transport("tcp: nonblocking failed"))?;
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 8);
    let rt = grpcx_rt::Runtime::new(workers)
        .map_err(|_| RpcError::Transport("rt: runtime init failed"))?;
    // Tasks can't borrow the caller's `stop` (`spawn` needs
    // 'static) — they watch this owned mirror instead.
    let task_stop = Arc::new(AtomicBool::new(false));
    let live = Arc::new(AtomicUsize::new(0));
    let mut wakes: Vec<Weak<Notify>> = Vec::new();
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    ))]
    let mut parker: Option<FdParker> = None;

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let fd = stream.as_raw_fd();
                let t = wrap(stream)?;
                let conn = accept(server);
                let wake = Arc::new(Notify::new());
                wakes.retain(|w| w.strong_count() > 0);
                wakes.push(Arc::downgrade(&wake));
                let task = TaskCtx {
                    stop: Arc::clone(&task_stop),
                    wake,
                    wakeups: Arc::clone(wakeups),
                    #[cfg(feature = "transport-ws-mux")]
                    rt: rt.handle(),
                };
                let server = server.clone();
                let live = Arc::clone(&live);
                live.fetch_add(1, Ordering::AcqRel);
                rt.spawn(async move {
                    drive_tcp_conn(t, conn, fd, server, task).await;
                    live.fetch_sub(1, Ordering::AcqRel);
                });
                // Re-poll immediately — accepts arrive in bursts.
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {
                task_stop.store(true, Ordering::Relaxed);
                notify_all(&wakes);
                return Err(RpcError::Transport("tcp: accept failed"));
            }
        }
        // Quiet listener: park until a connection attempt lands
        // (or one stall slice — bounds stop latency).
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd"
        ))]
        {
            if parker.is_none() {
                parker = Some(FdParker::new(listener.as_raw_fd())?);
            }
            if let Some(p) = parker.as_mut() {
                p.park(PARK_SLICE)?;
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

    // Wind down: every task is woken to see the flag. The cap
    // is a dead-man guard, not an expected path; dropping the
    // Runtime joins its workers either way.
    task_stop.store(true, Ordering::Relaxed);
    notify_all(&wakes);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while live.load(Ordering::Acquire) > 0 && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    Ok(())
}

fn notify_all(wakes: &[Weak<Notify>]) {
    for w in wakes.iter().filter_map(Weak::upgrade) {
        w.notify();
    }
}
