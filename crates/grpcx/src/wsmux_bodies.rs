// Request bodies a ws-mux server holds before their call starts or
// dispatches, counted into the link budget on a link without
// windows.

use super::super::binary_frame;
use super::WsMuxServerConn;
use crate::mux::{RecvStream, respond_status_mux};
use crate::stream::batch::BATCH_CAP;
use crate::stream::mux_calls::{LINK_BUDGET, MuxCalls};
use crate::{Status, StatusCode};
use alloc::collections::BTreeMap;
use alloc::string::ToString;
use core::sync::atomic::Ordering;

impl WsMuxServerConn {
    pub(super) fn body_len(&self, sid: u32) -> usize {
        self.streams.get(&sid).map_or(0, |st| st.body.len())
    }

    /// On a link without windows, request bodies held before their
    /// call starts or dispatches count into the link budget, and
    /// one body holds at most what a plain call may collect (a
    /// plain call's whole body waits here until its END; a
    /// streaming call's only until the next dispatch); a stream
    /// whose body would pass either is answered RESOURCE_EXHAUSTED
    /// and dropped.
    pub(super) fn charge_body(&mut self, sid: u32, before: usize) {
        let now = self.body_len(sid);
        let budget = self.calls.budget();
        if now <= before {
            budget.fetch_sub(before - now, Ordering::Relaxed);
            return;
        }
        let grown = now - before;
        if now <= BATCH_CAP && budget.load(Ordering::Relaxed) + grown <= LINK_BUDGET {
            budget.fetch_add(grown, Ordering::Relaxed);
            return;
        }
        budget.fetch_sub(before, Ordering::Relaxed);
        self.streams.remove(&sid);
        let s = Status {
            code: StatusCode::ResourceExhausted,
            message: "requests exceed the size limit".to_string(),
        };
        for f in respond_status_mux(sid, &s) {
            self.out_queue.push(binary_frame(f, None));
        }
    }
}

/// A stream leaves `streams`: its body no longer counts.
pub(super) fn take_stream(
    streams: &mut BTreeMap<u32, RecvStream>,
    calls: &MuxCalls,
    sid: u32,
) -> RecvStream {
    let st = streams.remove(&sid).expect("listed by the caller");
    if !calls.windowed {
        calls.budget().fetch_sub(st.body.len(), Ordering::Relaxed);
    }
    st
}
