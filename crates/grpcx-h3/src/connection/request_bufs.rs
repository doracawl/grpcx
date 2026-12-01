//! Releasing a finished request's state, and the spare buffers a
//! new request starts from.

use super::{Connection, RequestState};
use crate::RequestStream;

/// Capacity a recycled request buffer keeps at most.
const SPARE_KEEP: usize = 64 * 1024;

impl Connection {
    /// Release all connection-side state for a finished
    /// request stream (v1.3): the H/3 `RequestState` and
    /// the underlying L4 stream entry. Call once the
    /// caller has consumed everything it needs (headers /
    /// body / trailers) — further reads on the handle
    /// return empty/`None`. Without this, every RPC leaks
    /// one dead request entry and the per-pump stream
    /// sweep degrades linearly with call count.
    pub fn close_request(&mut self, stream: &RequestStream) {
        if let Some(mut st) = self.requests.remove(&stream.sid.0) {
            // Recycle the big per-request buffers (see
            // `spare_request_bufs`).
            for mut b in [
                core::mem::take(&mut st.in_buf),
                core::mem::take(&mut st.body),
            ] {
                if b.capacity() > 0 && self.spare_request_bufs.len() < 8 {
                    b.clear();
                    // one large body must not pin its peak for good
                    b.shrink_to(SPARE_KEEP);
                    self.spare_request_bufs.push(b);
                }
            }
        }
        self.quic.close_stream(stream.sid);
    }

    /// A `RequestState` with its two big buffers taken from
    /// the spare pool when available (capacity recycling —
    /// see `spare_request_bufs`).
    pub(super) fn fresh_request_state(&mut self) -> RequestState {
        let mut st = RequestState::default();
        if let Some(b) = self.spare_request_bufs.pop() {
            st.in_buf = b;
        }
        if let Some(b) = self.spare_request_bufs.pop() {
            st.body = b;
        }
        st
    }
}
