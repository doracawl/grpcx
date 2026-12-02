// State one streaming call shares between the application
// (StreamTx / StreamRx, any task or thread) and the connection
// loop that owns the wire. Both directions are bounded: the
// application's sends wait while OUT_CAP bytes are queued, and
// the loop takes inbound bytes only up to `in_allowed`, so a
// reader that stops reading stops its peer through the
// transport's flow control (QUIC credit, ws-mux windows).
//
// Wakes go to exactly one party: the receiver when a whole
// message or the end is there, the sender when queue room
// opens, the connection loop when it has new work.

use crate::{Metadata, RpcError, Status, StatusCode};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::Waker;
use grpcx_rt::Notify;
use std::sync::{Mutex, MutexGuard};

/// Bytes of framed messages the application may queue before
/// a send waits (one larger message is always taken).
pub(crate) const OUT_CAP: usize = 64 * 1024;
/// Unread inbound bytes past which the loop stops taking more
/// (the receive window of a call).
pub(crate) const IN_CAP: usize = 256 * 1024;
/// Largest inbound message, unless the service of a server call
/// sets its own (`StreamingService::max_message`).
pub(crate) const MAX_MESSAGE: usize = 4 << 20;
const FRAME_HEADER: usize = 5;

/// How the sending side ends once its queue is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OutEnd {
    /// Client half-close.
    Fin,
    /// Server reply end: status and trailing metadata.
    Trailers(Status, Metadata),
}

#[derive(Default)]
pub(crate) struct State {
    in_buf: Vec<u8>,
    in_pos: usize,
    in_total: u64,
    in_consumed: u64,
    in_end: Option<Result<Metadata, Status>>,
    leading: Option<Metadata>,
    reported_allowed: u64,
    rx_waker: Option<Waker>,
    out: VecDeque<Vec<u8>>,
    out_front: usize,
    out_bytes: usize,
    out_end: Option<OutEnd>,
    out_end_taken: bool,
    tx_waker: Option<Waker>,
    failed: Option<RpcError>,
    tx_alive: bool,
    rx_alive: bool,
    /// The link-wide count of unread bytes this call adds to.
    budget: Option<Arc<AtomicUsize>>,
    /// Largest message this call takes; a head declaring more
    /// fails the call before its body is buffered.
    max_message: usize,
}

impl Drop for State {
    fn drop(&mut self) {
        self.uncharge(self.in_buf.len() - self.in_pos);
    }
}

pub(crate) struct Shared {
    st: Mutex<State>,
    conn: Arc<Notify>,
    pub(crate) client: bool,
}

impl Shared {
    pub(crate) fn new(conn: Arc<Notify>, client: bool) -> Arc<Self> {
        let mut st = State::default();
        st.tx_alive = true;
        st.rx_alive = true;
        st.reported_allowed = IN_CAP as u64;
        st.max_message = MAX_MESSAGE;
        Arc::new(Shared {
            st: Mutex::new(st),
            conn,
            client,
        })
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().expect("call state")
    }

    pub(crate) fn set_max_message(&self, n: usize) {
        self.lock().max_message = n;
    }

    #[cfg(feature = "transport-wt")]
    pub(crate) fn max_message(&self) -> usize {
        self.lock().max_message
    }

    pub(crate) fn wake_conn(&self) {
        self.conn.notify();
    }

    /// Count this call's unread bytes into `budget` from now on.
    #[cfg(feature = "transport-ws-mux")]
    pub(crate) fn charge_to(&self, budget: Arc<AtomicUsize>) {
        let mut st = self.lock();
        budget.fetch_add(st.in_buf.len() - st.in_pos, Ordering::Relaxed);
        st.budget = Some(budget);
    }

    // ---- connection side ----

    /// Inbound offset the loop may fill up to: one window past
    /// what the application consumed, and always far enough to
    /// complete the message at the head.
    #[cfg(any(feature = "transport-ws-mux", feature = "transport-wt"))]
    pub(crate) fn in_allowed(&self) -> u64 {
        let mut st = self.lock();
        if !st.rx_alive {
            // nobody reads: whatever arrives is dropped
            return st.in_total + IN_CAP as u64;
        }
        let a = st.allowed();
        st.reported_allowed = a;
        a
    }

    /// Bytes the loop may take now.
    #[cfg(feature = "transport-h3")]
    pub(crate) fn in_room(&self) -> usize {
        let mut st = self.lock();
        if !st.rx_alive {
            return usize::MAX;
        }
        let a = st.allowed();
        st.reported_allowed = a;
        a.saturating_sub(st.in_total) as usize
    }

    /// Bytes received so far.
    #[cfg(any(feature = "transport-ws-mux", feature = "transport-wt"))]
    pub(crate) fn in_total(&self) -> u64 {
        self.lock().in_total
    }

    /// Append received message bytes. `Err` when the head message
    /// declares more than the call's cap; the call has failed.
    #[cfg(any(feature = "transport-ws-mux", feature = "transport-wt"))]
    pub(crate) fn push_in(&self, bytes: &[u8]) -> Result<(), ()> {
        self.fill_in(|buf| {
            buf.extend_from_slice(bytes);
            bytes.len()
        })
    }

    /// [`push_in`](Self::push_in) with `fill` appending straight
    /// into the call's buffer (it returns how many bytes it added),
    /// which spares a copy and a buffer per read.
    pub(crate) fn fill_in(&self, fill: impl FnOnce(&mut Vec<u8>) -> usize) -> Result<(), ()> {
        let waker = {
            let mut st = self.lock();
            if !st.rx_alive {
                let mut drop_buf = Vec::new();
                st.in_total += fill(&mut drop_buf) as u64;
                return Ok(());
            }
            let n = fill(&mut st.in_buf);
            st.in_total += n as u64;
            if let Some(b) = &st.budget {
                b.fetch_add(n, Ordering::Relaxed);
            }
            if st.head_len().is_some_and(|l| l > st.max_message) {
                st.failed = Some(too_large());
                let w = (st.rx_waker.take(), st.tx_waker.take());
                drop(st);
                wake2(w);
                return Err(());
            }
            if n > 0 && st.head_ready() {
                st.rx_waker.take()
            } else {
                None
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
        Ok(())
    }

    pub(crate) fn set_leading(&self, md: Metadata) {
        self.lock().leading = Some(md);
    }

    /// The peer's direction ended: `Ok(trailers)` or a non-OK
    /// status.
    pub(crate) fn end_in(&self, end: Result<Metadata, Status>) {
        let w = {
            let mut st = self.lock();
            if st.in_end.is_none() {
                st.in_end = Some(end);
            }
            st.rx_waker.take()
        };
        if let Some(w) = w {
            w.wake();
        }
    }

    /// Take up to `max` queued outbound bytes, and the end marker
    /// once the queue is empty (handed out once).
    pub(crate) fn take_out(&self, max: usize) -> (Vec<u8>, Option<OutEnd>) {
        let mut out = Vec::new();
        let (_, end) = self.take_out_with(max, |chunk| out.extend_from_slice(chunk));
        (out, end)
    }

    /// [`take_out`](Self::take_out) handing each queued piece to
    /// `sink` in place; returns how many bytes it took.
    pub(crate) fn take_out_with(
        &self,
        max: usize,
        mut sink: impl FnMut(&[u8]),
    ) -> (usize, Option<OutEnd>) {
        let mut taken = 0;
        let (end, waker) = {
            let mut st = self.lock();
            let was_full = st.out_bytes >= OUT_CAP;
            while taken < max {
                let from = st.out_front;
                let Some(front) = st.out.front() else { break };
                let take = (front.len() - from).min(max - taken);
                sink(&front[from..from + take]);
                taken += take;
                let done = from + take == front.len();
                st.out_front = if done { 0 } else { from + take };
                if done {
                    st.out.pop_front();
                }
            }
            st.out_bytes -= taken;
            let end = if st.out.is_empty() && !st.out_end_taken {
                st.out_end_taken = st.out_end.is_some();
                st.out_end.clone()
            } else {
                None
            };
            let w = if was_full && st.out_bytes < OUT_CAP {
                st.tx_waker.take()
            } else {
                None
            };
            (end, w)
        };
        if let Some(w) = waker {
            w.wake();
        }
        (taken, end)
    }

    /// Queued outbound bytes or an end marker not yet taken.
    pub(crate) fn has_out(&self) -> bool {
        let st = self.lock();
        st.out_bytes > 0 || (st.out_end.is_some() && !st.out_end_taken)
    }

    /// The call failed on the wire (reset, link death): both
    /// application sides see `err`.
    pub(crate) fn fail(&self, err: RpcError) {
        let w = {
            let mut st = self.lock();
            if st.failed.is_none() {
                st.failed = Some(err);
            }
            (st.rx_waker.take(), st.tx_waker.take())
        };
        wake2(w);
    }

    /// Both application handles are gone.
    pub(crate) fn abandoned(&self) -> bool {
        let st = self.lock();
        !st.tx_alive && !st.rx_alive
    }

    /// The server handler finished: its reply ends with `end`.
    pub(crate) fn finish_reply(&self, end: OutEnd) {
        {
            let mut st = self.lock();
            if st.out_end.is_none() {
                st.out_end = Some(end);
            }
        }
        self.wake_conn();
    }

    // ---- application side ----

    pub(crate) fn rx_dropped(&self) {
        let mut st = self.lock();
        st.rx_alive = false;
        let unread = st.in_buf.len() - st.in_pos;
        st.uncharge(unread);
        st.in_buf = Vec::new();
        st.in_pos = 0;
        drop(st);
        self.wake_conn();
    }

    pub(crate) fn tx_dropped(&self) {
        let mut st = self.lock();
        st.tx_alive = false;
        if self.client && st.out_end.is_none() {
            st.out_end = Some(OutEnd::Fin);
        }
        drop(st);
        self.wake_conn();
    }

    pub(crate) fn close_send(&self) {
        let mut st = self.lock();
        if st.out_end.is_some() || st.failed.is_some() {
            return;
        }
        st.out_end = Some(OutEnd::Fin);
        drop(st);
        self.wake_conn();
    }
}

fn too_large() -> RpcError {
    RpcError::Status(Status {
        code: StatusCode::ResourceExhausted,
        message: "message exceeds the size limit".into(),
    })
}

fn wake2(w: (Option<Waker>, Option<Waker>)) {
    if let Some(w) = w.0 {
        w.wake();
    }
    if let Some(w) = w.1 {
        w.wake();
    }
}

impl State {
    fn uncharge(&self, n: usize) {
        if let Some(b) = &self.budget {
            b.fetch_sub(n, Ordering::Relaxed);
        }
    }

    fn unread(&self) -> &[u8] {
        &self.in_buf[self.in_pos..]
    }

    /// Declared payload length of the message at the head.
    fn head_len(&self) -> Option<usize> {
        let u = self.unread();
        (u.len() >= FRAME_HEADER).then(|| u32::from_be_bytes([u[1], u[2], u[3], u[4]]) as usize)
    }

    fn head_ready(&self) -> bool {
        self.head_len()
            .is_some_and(|l| self.unread().len() >= FRAME_HEADER + l)
    }

    fn allowed(&self) -> u64 {
        let window = self.in_consumed + IN_CAP as u64;
        let head_end = self.head_len().map_or(0, |l| {
            self.in_consumed + (FRAME_HEADER + l.min(self.max_message)) as u64
        });
        window.max(head_end)
    }

    /// Pop the head message. `Some(Err)` on a compressed frame.
    pub(crate) fn pop_message(&mut self) -> Option<Result<Vec<u8>, RpcError>> {
        // a header that arrived behind an unread message was not at the
        // head when it came in
        if self.head_len().is_some_and(|l| l > self.max_message) {
            let e = too_large();
            self.failed = Some(e.clone());
            return Some(Err(e));
        }
        if !self.head_ready() {
            return None;
        }
        let len = self.head_len().expect("ready");
        let flag = self.unread()[0];
        let start = self.in_pos + FRAME_HEADER;
        let msg = self.in_buf[start..start + len].to_vec();
        self.in_pos = start + len;
        self.in_consumed += (FRAME_HEADER + len) as u64;
        self.uncharge(FRAME_HEADER + len);
        if self.in_pos * 2 >= self.in_buf.len() {
            self.in_buf.drain(..self.in_pos);
            self.in_pos = 0;
        }
        if flag != 0 {
            return Some(Err(RpcError::Codec("compressed message not negotiated")));
        }
        Some(Ok(msg))
    }

    /// The loop should look again: the application consumed half
    /// a window since the loop last measured.
    pub(crate) fn conn_wants_wake(&mut self) -> bool {
        self.allowed() >= self.reported_allowed + (IN_CAP / 2) as u64
    }

    pub(crate) fn in_end(&self) -> Option<&Result<Metadata, Status>> {
        self.in_end.as_ref()
    }

    pub(crate) fn unread_is_empty(&self) -> bool {
        self.unread().is_empty()
    }

    pub(crate) fn failed(&self) -> Option<&RpcError> {
        self.failed.as_ref()
    }

    pub(crate) fn leading(&self) -> Option<&Metadata> {
        self.leading.as_ref()
    }

    pub(crate) fn set_rx_waker(&mut self, w: &Waker) {
        self.rx_waker = Some(w.clone());
    }

    pub(crate) fn set_tx_waker(&mut self, w: &Waker) {
        self.tx_waker = Some(w.clone());
    }

    pub(crate) fn out_end(&self) -> Option<&OutEnd> {
        self.out_end.as_ref()
    }

    /// Queue one framed message; `false` while the queue is full
    /// (an empty queue always takes one). The second value tells
    /// whether the queue was empty before.
    pub(crate) fn push_out(&mut self, msg: &[u8]) -> Option<bool> {
        if self.out_bytes >= OUT_CAP {
            return None;
        }
        let was_empty = self.out_bytes == 0;
        let len = u32::try_from(msg.len()).expect("message exceeds u32::MAX");
        let mut framed = Vec::with_capacity(FRAME_HEADER + msg.len());
        framed.push(0);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(msg);
        self.out_bytes += framed.len();
        self.out.push_back(framed);
        Some(was_empty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(len: usize) -> Vec<u8> {
        let mut m = vec![0u8];
        m.extend_from_slice(&(len as u32).to_be_bytes());
        m.resize(FRAME_HEADER + len, 7);
        m
    }

    /// A message over the cap fails the call whether its header
    /// arrived at the head or behind a message not yet read.
    #[test]
    fn a_message_over_the_cap_fails_however_it_arrived() {
        let s = Shared::new(Arc::new(Notify::new()), false);
        s.set_max_message(8);
        let mut both = framed(2);
        both.extend_from_slice(&framed(9)[..FRAME_HEADER + 4]);
        assert!(
            s.push_in(&both).is_ok(),
            "the header came in behind the first"
        );
        let mut st = s.lock();
        assert_eq!(st.pop_message().unwrap().unwrap(), vec![7; 2]);
        assert!(
            matches!(st.pop_message(), Some(Err(RpcError::Status(e))) if e.code == StatusCode::ResourceExhausted)
        );
        assert!(st.failed().is_some());
        drop(st);
        let at_head = Shared::new(Arc::new(Notify::new()), false);
        at_head.set_max_message(8);
        assert!(at_head.push_in(&framed(9)[..FRAME_HEADER]).is_err());
    }
}
