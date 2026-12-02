// One accepted TCP connection's serve task: rounds of flush,
// read, dispatch and produce, then a park until the socket, a
// streaming call or a deadline of its own wakes it.

use super::super::DatagramTransport;
use super::TcpServeConn;
use crate::RpcError;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;
use grpcx_io::Interest;
use grpcx_rt::Notify;
use std::time::Instant;

/// What every connection task gets from the accept loop.
pub(super) struct TaskCtx {
    pub(super) stop: Arc<AtomicBool>,
    pub(super) wake: Arc<Notify>,
    pub(super) wakeups: Arc<AtomicU64>,
    #[cfg(feature = "transport-ws-mux")]
    pub(super) rt: grpcx_rt::RtHandle,
    #[cfg(feature = "transport-ws-mux")]
    pub(super) peer: std::net::SocketAddr,
}

/// Bytes a connection may have queued for a socket that does
/// not take them before it stops reading and producing: a peer
/// that stops reading then holds back only its own connection.
/// A round hands a ws-mux connection's streaming calls at most
/// what is left below it; other output (a plain call's answer,
/// h2c and tcp-mux frames) is queued whole, and the connection
/// then waits until the backlog is below it again.
const SEND_HIGH: usize = 1 << 20;

/// Longest a connection lives once it starts closing: its last
/// bytes go out and it keeps reading and dropping what the peer
/// sends, so unread data does not turn the close into a reset that
/// could cut those bytes off, but a peer that neither reads nor
/// closes cannot hold it open.
const CLOSE_LINGER: Duration = Duration::from_secs(1);

/// Bytes one round reads before it dispatches, so a streaming
/// call's first request bytes wait in the connection for about
/// this much at most before the call starts and takes them.
const READ_ROUND: usize = 1 << 20;

/// One connection's serve task: drain → pump → dispatch →
/// flush, then park (see the module notes). Writes never wait:
/// what the socket refuses stays queued, and the task parks for
/// room while it has a backlog. Peer errors end the task — a
/// client hanging up is lifecycle, not failure — and a poisoned
/// connection does not take the server down.
pub(super) async fn drive_tcp_conn<C: TcpServeConn, T: DatagramTransport>(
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
        peer: crate::Peer {
            addr: Some(task.peer),
            ..crate::Peer::default()
        },
    });
    // Passive idle GC: reap once neither inbound bytes nor a
    // served call land within max_connection_idle; checked after
    // the drain, so queued bytes and handler time never count.
    let mut clocks = Clocks {
        max_idle: server.max_connection_idle(),
        max_stall: server.max_send_stall(),
        last_active: Instant::now(),
        first_call: server.first_call_within().map(|d| (Instant::now(), d)),
        stalled: None,
        closing: None,
        shut: false,
    };
    // the backlog a round left: what the socket takes while the
    // task is parked counts as progress of the next round
    let mut prev_backlog = 0;
    while !task.stop.load(Ordering::Relaxed) {
        let Ok(round) = serve_round(
            &mut t,
            &mut conn,
            &server,
            &mut clocks.last_active,
            prev_backlog,
        ) else {
            return;
        };
        prev_backlog = round.backlog;
        if round.called {
            clocks.first_call = None;
        }
        let Ok(wait) = clocks.wait(&round, conn.closing(), &mut t, conn.next_wait()) else {
            return; // reaped, stalled or closed: the task exits, conn drops
        };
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

/// The deadlines a connection keeps between rounds.
struct Clocks {
    max_idle: Option<Duration>,
    max_stall: Duration,
    last_active: Instant,
    /// Since when, and for how long, the connection may go without
    /// starting a call; `None` once it started one.
    first_call: Option<(Instant, Duration)>,
    /// Since when a full backlog has not shrunk.
    stalled: Option<Instant>,
    /// Since when the connection is closing.
    closing: Option<Instant>,
    /// The write side is shut: the last bytes are out.
    shut: bool,
}

impl Clocks {
    /// How long the task may park after `round`, at most `wait`
    /// (`None`: until woken); `Err` once a deadline passed.
    fn wait<T: DatagramTransport>(
        &mut self,
        round: &Round,
        closing: bool,
        t: &mut T,
        mut wait: Option<Duration>,
    ) -> Result<Option<Duration>, ()> {
        let mut deadline = |since: Instant, limit: Duration| {
            let left = limit.checked_sub(since.elapsed()).ok_or(())?;
            wait = Some(wait.map_or(left, |w| w.min(left)));
            Ok(())
        };
        if let Some(budget) = self.max_idle {
            deadline(self.last_active, budget)?;
        }
        if let Some((since, within)) = self.first_call {
            deadline(since, within)?;
        }
        if closing {
            // counted from the start of the close, not from the last
            // write: a backlog the peer never takes must not hold it
            let since = *self.closing.get_or_insert_with(Instant::now);
            if round.backlog == 0 && !self.shut {
                t.shutdown_write();
                self.shut = true;
            }
            deadline(since, CLOSE_LINGER)?;
        }
        if round.drained || self.max_stall == Duration::MAX {
            self.stalled = None;
        } else {
            // the peer takes nothing we owe it
            let since = *self.stalled.get_or_insert_with(Instant::now);
            deadline(since, self.max_stall)?;
        }
        Ok(wait)
    }
}

struct Round {
    progressed: bool,
    /// The connection started or served a call.
    called: bool,
    /// Bytes still queued for the socket.
    backlog: usize,
    /// The backlog is below the limit, or smaller than the
    /// previous round left it.
    drained: bool,
}

/// Flush, read, dispatch and produce as far as the send backlog
/// allows.
fn serve_round<C: TcpServeConn, T: DatagramTransport>(
    t: &mut T,
    conn: &mut C,
    server: &crate::Server,
    last_active: &mut Instant,
    prev_backlog: usize,
) -> Result<Round, RpcError> {
    let before = t.flush()?;
    let mut backlog = before;
    let mut progressed = false;
    let mut called = false;
    let mut read = 0;
    while backlog < SEND_HIGH && read < READ_ROUND {
        let Some(chunk) = t.recv()? else { break };
        progressed = true;
        read += chunk.len();
        *last_active = Instant::now();
        conn.limit_output(SEND_HIGH - backlog);
        for out in conn.pump(Some(&chunk))? {
            t.send_queued(&out)?;
        }
        backlog = t.flush()?;
    }
    if backlog < SEND_HIGH {
        conn.limit_output(SEND_HIGH - backlog);
        if conn.dispatch(server)? > 0 {
            progressed = true;
            called = true;
            *last_active = Instant::now();
        }
    }
    // a full backlog stops production too: a call's frames would
    // otherwise pile up behind a peer that does not read
    if backlog < SEND_HIGH {
        conn.limit_output(SEND_HIGH - backlog);
        for out in conn.pump(None)? {
            progressed = true;
            t.send_queued(&out)?;
        }
        backlog = t.flush()?;
    } else {
        conn.tick()?;
    }
    // bytes leaving the backlog are progress too, also those the
    // socket took while the task was parked: a round that sees only
    // those resets the stall clock, and parking after it would leave
    // a full backlog with no deadline
    progressed |= backlog < before || before < prev_backlog;
    Ok(Round {
        progressed,
        called,
        backlog,
        drained: backlog < SEND_HIGH || backlog < prev_backlog,
    })
}

#[cfg(all(test, unix))]
#[path = "tcp_conn_tests.rs"]
mod tests;
