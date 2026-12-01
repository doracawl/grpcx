// The streaming calls of one mux link (ws-mux, either side).

use super::call::Shared;
use super::mux::{MuxCall, WINDOW};
use crate::RpcError;
use crate::mux::RecvStream;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Streaming calls one link holds at most; a peer that opens
/// more has the extra ones reset.
pub(crate) const MAX_CALLS: usize = 1024;
/// Bytes one call may hand the link per round when the link has
/// no windows (fairness between calls only).
const UNWINDOWED_ROUND: usize = 256 * 1024;
/// Bytes the calls of one link hold unread, together, before a
/// call on a link without windows fails rather than add more.
/// Plain calls collecting their requests count in on both kinds
/// of link, as do request bodies a server holds before their
/// call starts on a link without windows.
pub(crate) const LINK_BUDGET: usize = 16 << 20;

#[derive(Default)]
pub(crate) struct MuxCalls {
    calls: BTreeMap<u32, MuxCall>,
    pub(crate) windowed: bool,
    budget: Arc<AtomicUsize>,
    /// The call the next flush serves first.
    next: u32,
}

impl MuxCalls {
    pub(crate) fn new(windowed: bool) -> Self {
        MuxCalls {
            calls: BTreeMap::new(),
            windowed,
            budget: Arc::default(),
            next: 0,
        }
    }

    /// The link-wide count of unread and collected request bytes.
    pub(crate) fn budget(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.budget)
    }

    pub(crate) fn len(&self) -> usize {
        self.calls.len()
    }

    /// Route an inbound frame; `None` when `sid` is not a
    /// streaming call of this link.
    pub(crate) fn route(
        &mut self,
        sid: u32,
        ty: u8,
        end: bool,
        payload: &[u8],
    ) -> Option<Result<(), RpcError>> {
        let call = self.calls.get_mut(&sid)?;
        if !self.windowed
            && ty == crate::mux::MUX_DATA
            && self.budget.load(Ordering::Relaxed) + payload.len() > LINK_BUDGET
        {
            call.overflowed();
            return Some(Ok(()));
        }
        Some(call.on_frame(ty, end, payload))
    }

    /// Add a call. On the server, `st` holds what arrived before
    /// the call started (headers already parsed).
    pub(crate) fn insert(&mut self, sid: u32, shared: Arc<Shared>, client: bool, st: RecvStream) {
        // on a windowed link each call's unread bytes are bounded
        // by its window already; only plain calls collecting
        // their requests (batch.rs) count into the budget there
        if !self.windowed {
            shared.charge_to(Arc::clone(&self.budget));
        }
        let mut call = MuxCall::new(shared, client, self.windowed);
        if !st.body.is_empty() {
            let _ = call.on_frame(crate::mux::MUX_DATA, false, &st.body);
        }
        if st.end_seen {
            let _ = call.on_frame(crate::mux::MUX_DATA, true, &[]);
        }
        self.calls.insert(sid, call);
    }

    /// Outbound mux frames of the calls, at most about `room`
    /// bytes in all (taken off `room`), starting after the call
    /// the last flush stopped at; finished calls go.
    pub(crate) fn flush(&mut self, out: &mut Vec<Vec<u8>>, room: &mut usize) -> bool {
        let per_call = if self.windowed {
            usize::MAX
        } else {
            UNWINDOWED_ROUND
        };
        let mut progressed = false;
        let mut turn = |sid: u32, c: &mut MuxCall, room: &mut usize| {
            if *room == 0 {
                return false;
            }
            let n0 = out.len();
            progressed |= c.produce(sid, per_call.min(*room), out);
            let n: usize = out[n0..].iter().map(Vec::len).sum();
            *room = room.saturating_sub(n);
            true
        };
        let start = self.next;
        let mut stop = None;
        for (sid, c) in self.calls.range_mut(start..) {
            if !turn(*sid, c, room) {
                stop = Some(*sid);
                break;
            }
        }
        if stop.is_none() {
            for (sid, c) in self.calls.range_mut(..start) {
                if !turn(*sid, c, room) {
                    stop = Some(*sid);
                    break;
                }
            }
        }
        self.next = stop.unwrap_or(start);
        self.calls.retain(|_, c| !c.finished());
        progressed
    }

    /// The link is gone: every call fails.
    pub(crate) fn fail_all(&mut self, err: RpcError) {
        for c in core::mem::take(&mut self.calls).into_values() {
            c.shared.fail(err.clone());
        }
    }
}

/// Body a stream may carry before its call starts on a windowed
/// link (the initial window).
pub(crate) const INITIAL_BODY: usize = WINDOW as usize;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mux::MUX_DATA;
    use grpcx_rt::Notify;

    /// On a windowed link a call's unread bytes stay within its
    /// window and do not count into the link budget, so slow
    /// readers leave it to the plain calls collecting requests.
    #[test]
    fn windowed_calls_leave_the_budget_alone() {
        let mut calls = MuxCalls::new(true);
        let wake = Arc::new(Notify::new());
        let chunk = [0u8; 64 * 1024 - 4];
        let _held: Vec<Arc<Shared>> = (0..64u32)
            .map(|i| {
                let s = Shared::new(Arc::clone(&wake), false);
                calls.insert(2 * i + 1, Arc::clone(&s), false, RecvStream::default());
                for _ in 0..4 {
                    calls
                        .route(2 * i + 1, MUX_DATA, false, &chunk)
                        .unwrap()
                        .unwrap();
                }
                s
            })
            .collect();
        assert_eq!(calls.budget().load(Ordering::Relaxed), 0);
    }

    /// On a link without windows, calls nobody reads hold at most
    /// the link's budget together; the call that would pass it fails.
    #[test]
    fn unwindowed_calls_share_one_budget() {
        let mut calls = MuxCalls::new(false);
        let wake = Arc::new(Notify::new());
        let shared: Vec<Arc<Shared>> = (0..4u32)
            .map(|i| {
                let s = Shared::new(Arc::clone(&wake), false);
                calls.insert(2 * i + 1, Arc::clone(&s), false, RecvStream::default());
                s
            })
            .collect();
        // empty messages, so every byte is a whole frame header
        let chunk = [0u8; 64 * 1024 - 4];
        for i in 0..4u32 {
            for _ in 0..160 {
                calls
                    .route(2 * i + 1, MUX_DATA, false, &chunk)
                    .unwrap()
                    .unwrap();
            }
        }
        let held: u64 = shared.iter().map(|s| s.in_total()).sum();
        assert!(held <= LINK_BUDGET as u64, "calls hold {held} bytes");
        let failed = shared
            .iter()
            .filter(|s| matches!(s.lock().failed(), Some(RpcError::Status(st)) if st.code == crate::StatusCode::ResourceExhausted))
            .count();
        assert!(failed >= 1, "no call failed");
    }
}
