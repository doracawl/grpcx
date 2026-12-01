// The streaming calls of one mux link (ws-mux, either side).

use super::call::Shared;
use super::mux::{MuxCall, WINDOW};
use crate::RpcError;
use crate::mux::RecvStream;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Streaming calls one link holds at most; a peer that opens
/// more has the extra ones reset.
pub(crate) const MAX_CALLS: usize = 1024;
/// Bytes one call may hand the link per round when the link has
/// no windows (fairness between calls only).
const UNWINDOWED_ROUND: usize = 256 * 1024;

#[derive(Default)]
pub(crate) struct MuxCalls {
    calls: BTreeMap<u32, MuxCall>,
    pub(crate) windowed: bool,
}

impl MuxCalls {
    pub(crate) fn new(windowed: bool) -> Self {
        MuxCalls {
            calls: BTreeMap::new(),
            windowed,
        }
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
        Some(self.calls.get_mut(&sid)?.on_frame(ty, end, payload))
    }

    /// Add a call. On the server, `st` holds what arrived before
    /// the call started (headers already parsed).
    pub(crate) fn insert(&mut self, sid: u32, shared: Arc<Shared>, client: bool, st: RecvStream) {
        let mut call = MuxCall::new(shared, client, self.windowed);
        if !st.body.is_empty() {
            let _ = call.on_frame(crate::mux::MUX_DATA, false, &st.body);
        }
        if st.end_seen {
            let _ = call.on_frame(crate::mux::MUX_DATA, true, &[]);
        }
        self.calls.insert(sid, call);
    }

    /// Outbound mux frames of every call; finished calls go.
    pub(crate) fn flush(&mut self, out: &mut Vec<Vec<u8>>) -> bool {
        let mut progressed = false;
        let room = if self.windowed {
            usize::MAX
        } else {
            UNWINDOWED_ROUND
        };
        self.calls.retain(|sid, c| {
            progressed |= c.produce(*sid, room, out);
            !c.finished()
        });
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
