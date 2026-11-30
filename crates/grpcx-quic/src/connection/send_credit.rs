//! What the application sees of the send side of a stream:
//! room left in its send buffer and credit from the peer.

use super::Connection;
use super::flow::PeerParams;
use crate::StreamId;

impl Connection {
    /// How many more bytes `stream` accepts before its send
    /// buffer (queued plus unacknowledged) reaches the cap set
    /// by [`set_stream_send_buffer`](Self::set_stream_send_buffer).
    /// [`write_stream`](Self::write_stream) itself never
    /// refuses bytes; callers that want backpressure stop
    /// writing at zero. When the peer stops reading, its
    /// credit runs out, nothing more leaves, and this reaches
    /// zero. It is also zero while the stream is held back
    /// ([`stream_blocked`](Self::stream_blocked)).
    pub fn stream_send_capacity(&self, stream: StreamId) -> usize {
        if self.stream_blocked(stream).is_some() {
            return 0;
        }
        let held = self
            .streams
            .get(&stream.0)
            .map_or(0, |st| st.pending_send.len() - st.acked_cursor);
        self.flow.send_buffer.saturating_sub(held)
    }

    /// Set the per-stream send-buffer cap used by
    /// [`stream_send_capacity`](Self::stream_send_capacity)
    /// (default
    /// [`DEFAULT_STREAM_SEND_BUFFER`](super::DEFAULT_STREAM_SEND_BUFFER)).
    pub fn set_stream_send_buffer(&mut self, bytes: usize) {
        self.flow.send_buffer = bytes;
    }

    /// Credit we still hold from the peer on `stream`
    /// (`None` for an unknown stream or while the peer's
    /// parameters are unknown;
    /// `u64::MAX` when the peer does no flow control).
    pub fn stream_send_credit(&mut self, stream: StreamId) -> Option<u64> {
        if matches!(self.flow.peer, PeerParams::Unknown) {
            return None;
        }
        let side = self.side;
        let st = self.streams.get_mut(&stream.0)?;
        st.fc.init(stream.0, side, &self.flow);
        Some(st.fc.send_room(st.sent_offset).min(self.flow.send_room()))
    }
}
