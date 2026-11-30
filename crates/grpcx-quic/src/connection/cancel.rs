//! Cancelling streams both ways: our cancel, the peer's
//! RESET_STREAM and STOP_SENDING, and the short memory of
//! reset streams that filters their late frames.

use super::Connection;
use super::flow::check_final_size;
use crate::frame::Frame;
use crate::{Error, StreamId};

/// Reset streams remembered with their final size.
const RECENTLY_RESET: usize = 64;

impl Connection {
    /// Eager cancel (1.9): reset BOTH directions of the
    /// stream — RESET_STREAM for our send side (pending
    /// data + retransmit spans purged, final size = bytes
    /// already on the wire) and STOP_SENDING for the
    /// peer's. The frames are loss-recovered like the other
    /// control frames; for one of our streams still past the
    /// peer's stream limit they wait for its MAX_STREAMS. The
    /// entry reaps once the peer's answering RESET_STREAM
    /// lands. No-op for unknown sids (call already complete).
    pub fn cancel_stream(&mut self, stream: StreamId, error_code: u64) {
        self.flow_release_unread(stream.0);
        if !self.streams.contains_key(&stream.0) {
            return;
        }
        self.reset_send_side(stream.0, error_code);
        self.pending_ctrl.push(Frame::StopSending {
            stream_id: stream,
            application_error_code: error_code,
        });
    }

    /// Receive side of STOP_SENDING: the peer doesn't want
    /// our data — abandon the send direction and answer
    /// with RESET_STREAM (RFC 9000 §3.5).
    pub(super) fn on_stop_sending(&mut self, sid: u64, error_code: u64) -> Result<(), Error> {
        self.check_send_side_frame(sid)?;
        self.reset_send_side(sid, error_code);
        Ok(())
    }

    /// Stop sending on `sid` and queue its RESET_STREAM;
    /// `false` when the stream is unknown or already reset.
    fn reset_send_side(&mut self, sid: u64, error_code: u64) -> bool {
        let Some(st) = self.streams.get_mut(&sid) else {
            return false;
        };
        if st.reset_sent {
            return false;
        }
        st.reset_sent = true;
        st.closing = true;
        super::send_streams::recount(self.side, sid, st, &mut self.flow.closed_unfinal_ours);
        // park the cursor at the end; queued retransmits go too
        st.send_cursor = st.pending_send.len();
        let final_size = st.sent_offset;
        self.retransmit_queue.retain(|sp| sp.sid != sid);
        self.pending_ctrl.push(Frame::ResetStream {
            stream_id: StreamId(sid),
            application_error_code: error_code,
            final_size,
        });
        if !self.reset_events.contains(&sid) {
            self.reset_events.push(sid);
        }
        true
    }

    /// The final size of `sid` if it was reset recently.
    pub(super) fn recently_reset_final(&self, sid: u64) -> Option<u64> {
        self.recently_reset
            .iter()
            .find(|&&(s, _)| s == sid)
            .map(|&(_, f)| f)
    }

    /// A frame ending at `end` for a recently reset stream is
    /// dropped, unless it moves the final size (RFC 9000 §4.5).
    pub(super) fn late_for_reset(&self, final_size: u64, end: u64, fin: bool) -> Result<(), Error> {
        check_final_size(Some(final_size), 0, end, fin)
    }

    fn note_recently_reset(&mut self, sid: u64, final_size: u64) {
        if self.recently_reset.len() >= RECENTLY_RESET {
            self.recently_reset.remove(0);
        }
        self.recently_reset.push((sid, final_size));
    }

    /// Receive side of RESET_STREAM: the peer abandoned
    /// their send direction — drop recv state, ignore late
    /// data, tell the upper layer.
    pub(super) fn on_peer_reset_stream(&mut self, sid: u64, final_size: u64) {
        let Some(st) = self.streams.get_mut(&sid) else {
            // Reset for a stream we never saw (or already
            // reaped) — remember it so trailing data is
            // dropped rather than re-registering.
            self.note_recently_reset(sid, final_size);
            return;
        };
        st.peer_reset = true;
        st.recv_buf.clear();
        st.recv_oob.clear();
        st.recv_fin = false;
        if !self.reset_events.contains(&sid) {
            self.reset_events.push(sid);
        }
        // Both directions dead — reap now; late in-flight
        // packets are filtered by `recently_reset`.
        if st.reset_sent {
            self.reclaim_stream(sid);
            self.note_recently_reset(sid, final_size);
        }
    }
}
