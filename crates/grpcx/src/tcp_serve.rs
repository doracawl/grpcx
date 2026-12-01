// Shared TCP accept loop (h2c / tcp-mux / ws-mux servers).
//
// The listener stays on the calling thread; each accepted
// connection runs as a task on a work-stealing runtime. A
// connection task parks until its socket is readable, its
// streaming calls wake it, or a deadline of its own (idle
// reaping, link liveness) passes; a quiet connection with no
// deadline does not wake at all. Stopping the server notifies
// every task.

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
))]
use super::FdParker;
use super::{DatagramTransport, TcpTransport};
use crate::RpcError;
use crate::live_tasks::LiveTasks;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;
use grpcx_io::Interest;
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

/// Bytes a connection may have queued for a socket that does
/// not take them before it stops reading and producing: a peer
/// that stops reading then holds back only its own connection.
const SEND_HIGH: usize = 1 << 20;

/// One connection's serve task: drain → pump → dispatch →
/// flush, then park (see the module notes). Writes never wait:
/// what the socket refuses stays queued, and the task parks for
/// room while it has a backlog. Peer errors end the task — a
/// client hanging up is lifecycle, not failure — and a poisoned
/// connection does not take the server down.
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
        let Ok(round) = serve_round(&mut t, &mut conn, &server, &mut last_active) else {
            return;
        };
        let mut wait = conn.next_wait();
        if let Some(budget) = max_idle {
            let Some(left) = budget.checked_sub(last_active.elapsed()) else {
                return; // reaped — task exits, conn drops
            };
            wait = Some(wait.map_or(left, |w| w.min(left)));
        }
        if round.progressed {
            grpcx_rt::yield_now().await;
            continue;
        }
        let interest = match round.backlog {
            0 => Interest::READABLE,
            n if n >= SEND_HIGH => Interest::WRITABLE,
            _ => Interest::READABLE.add(Interest::WRITABLE),
        };
        let either = grpcx_rt::race(grpcx_rt::ready(fd, interest), task.wake.notified());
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

struct Round {
    progressed: bool,
    /// Bytes still queued for the socket.
    backlog: usize,
}

/// Flush, read and dispatch as far as the send backlog allows.
fn serve_round<C: TcpServeConn, T: DatagramTransport>(
    t: &mut T,
    conn: &mut C,
    server: &crate::Server,
    last_active: &mut std::time::Instant,
) -> Result<Round, RpcError> {
    let before = t.flush()?;
    let mut backlog = before;
    let mut progressed = false;
    while backlog < SEND_HIGH {
        let Some(chunk) = t.recv()? else { break };
        progressed = true;
        *last_active = std::time::Instant::now();
        for out in conn.pump(Some(&chunk))? {
            t.send_queued(&out)?;
        }
        backlog = t.flush()?;
    }
    if backlog < SEND_HIGH && conn.dispatch(server)? > 0 {
        progressed = true;
        *last_active = std::time::Instant::now();
    }
    for out in conn.pump(None)? {
        progressed = true;
        t.send_queued(&out)?;
    }
    backlog = t.flush()?;
    // bytes leaving the backlog are progress too
    progressed |= backlog < before;
    Ok(Round {
        progressed,
        backlog,
    })
}

/// Longest the listener parks with no connection attempt: it
/// bounds only how soon a stop flag is seen (the flag cannot wake
/// it), so an idle listener wakes ten times a second.
const LISTEN_PARK: Duration = Duration::from_millis(100);

/// Listener parks, all serve loops (tests).
#[cfg(test)]
pub(crate) static LISTEN_PARKS: AtomicU64 = AtomicU64::new(0);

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
    let live = Arc::new(LiveTasks::default());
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
                live.enter();
                rt.spawn(async move {
                    drive_tcp_conn(t, conn, fd, server, task).await;
                    live.exit();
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
                p.park(LISTEN_PARK)?;
                #[cfg(test)]
                LISTEN_PARKS.fetch_add(1, Ordering::Relaxed);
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
    live.wait_idle(Duration::from_secs(2));
    Ok(())
}

fn notify_all(wakes: &[Weak<Notify>]) {
    for w in wakes.iter().filter_map(Weak::upgrade) {
        w.notify();
    }
}

#[cfg(all(test, feature = "transport-ws-mux"))]
mod tests {
    use super::*;

    /// An idle listener parks for the stop-flag slice, not in a
    /// tight loop.
    #[test]
    fn idle_listener_wakes_rarely() {
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = Arc::clone(&stop);
        let t = std::thread::spawn(move || {
            serve_tcp_until(&crate::Server::new(), "127.0.0.1:0", &s2, |s| {
                s.accept_ws_mux()
            })
        });
        std::thread::sleep(Duration::from_millis(200));
        let p0 = LISTEN_PARKS.load(Ordering::Relaxed);
        std::thread::sleep(Duration::from_secs(1));
        let parks = LISTEN_PARKS.load(Ordering::Relaxed) - p0;
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap().unwrap();
        assert!(parks <= 15, "{parks} listener wakes in 1 s");
    }
}
