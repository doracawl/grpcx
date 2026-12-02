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
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use grpcx_rt::Notify;
use tcp_conn::{TaskCtx, drive_tcp_conn};

#[path = "tcp_conn.rs"]
mod tcp_conn;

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

    /// At most `room` more bytes from the connection's streaming
    /// calls until the next call; their frames stop there.
    fn limit_output(&mut self, _room: usize) {}

    /// Run the connection's timers while it neither reads nor
    /// produces (a full send backlog); `Err`: the link is dead.
    fn tick(&mut self) -> Result<(), RpcError> {
        Ok(())
    }

    /// The connection queued its last bytes (a WebSocket Close): once
    /// they are written the serve loop half-closes the socket and
    /// reads until the peer closes too; written or not, the
    /// connection ends a short time after it started closing.
    fn closing(&self) -> bool {
        false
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
    serve_tcp_on_until(server, bind_tcp(addr)?, stop, accept)
}

/// [`serve_tcp_until`] on a listener the caller bound.
pub(crate) fn serve_tcp_on_until<C: TcpServeConn + Send + 'static>(
    server: &crate::Server,
    listener: std::net::TcpListener,
    stop: &AtomicBool,
    accept: impl Fn(&crate::Server) -> C,
) -> Result<(), RpcError> {
    serve_tcp_until_with(server, listener, stop, accept, TcpTransport::from_stream)
}

pub(crate) fn bind_tcp(addr: &str) -> Result<std::net::TcpListener, RpcError> {
    std::net::TcpListener::bind(addr).map_err(|_| RpcError::Transport("tcp: bind failed"))
}

/// Longest the listener parks with no connection attempt: it
/// bounds only how soon a stop flag is seen (the flag cannot wake
/// it), so an idle listener wakes ten times a second.
const LISTEN_PARK: Duration = Duration::from_millis(100);

/// Listener parks per listening thread (tests: other tests in the
/// process run listeners of their own).
#[cfg(test)]
static LISTEN_PARKS: std::sync::Mutex<Vec<(std::thread::ThreadId, u64)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn listen_parks(id: std::thread::ThreadId, add: u64) -> u64 {
    let mut all = LISTEN_PARKS.lock().unwrap();
    if !all.iter().any(|(t, _)| *t == id) {
        all.push((id, 0));
    }
    let e = all
        .iter_mut()
        .find(|(t, _)| *t == id)
        .expect("pushed above");
    e.1 += add;
    e.1
}

/// Serve on a bound TCP listener until `stop` flips. `wrap`
/// builds the per-connection transport from the accepted stream
/// (bare TCP, or the TLS middleware); the connection fd is
/// taken from the stream BEFORE wrapping, so the
/// [`DatagramTransport`] seam needs no fd surface. Task
/// wakeups count into the server's
/// [`connection_wakeups`](crate::Server::connection_wakeups).
pub(crate) fn serve_tcp_until_with<C, T>(
    server: &crate::Server,
    listener: std::net::TcpListener,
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
            Ok((stream, _peer)) => {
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
                    #[cfg(feature = "transport-ws-mux")]
                    peer: _peer,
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
                listen_parks(std::thread::current().id(), 1);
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

    fn idle_listener(stop: &Arc<AtomicBool>) -> std::thread::JoinHandle<Result<(), RpcError>> {
        let stop = Arc::clone(stop);
        std::thread::spawn(move || {
            serve_tcp_until(&crate::Server::new(), "127.0.0.1:0", &stop, |s| {
                s.accept_ws_mux()
            })
        })
    }

    /// An idle listener parks for the stop-flag slice, not in a
    /// tight loop; other listeners in the process (here two
    /// neighbours) do not count toward its wakes.
    #[test]
    fn idle_listener_wakes_rarely() {
        let stop = Arc::new(AtomicBool::new(false));
        let t = idle_listener(&stop);
        let neighbours = [idle_listener(&stop), idle_listener(&stop)];
        let id = t.thread().id();
        let parks_of = || listen_parks(id, 0);
        std::thread::sleep(Duration::from_millis(200));
        let p0 = parks_of();
        std::thread::sleep(Duration::from_secs(1));
        let parks = parks_of() - p0;
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap().unwrap();
        for n in neighbours {
            n.join().unwrap().unwrap();
        }
        assert!(parks <= 15, "{parks} listener wakes in 1 s");
    }
}
