//! What the application takes out of a stream's receive buffer.
//! Every byte taken returns credit to the peer.

use super::Connection;
use crate::StreamId;
use alloc::vec::Vec;

impl Connection {
    /// Drain currently-buffered bytes from the named stream into
    /// `out` and return `(bytes_read, fin)`. A `fin = true`
    /// indicates the peer finished the stream.
    pub fn read_stream(&mut self, stream: StreamId, out: &mut Vec<u8>) -> (usize, bool) {
        if let Some(st) = self.streams.get_mut(&stream.0) {
            let n = st.recv_buf.len();
            if out.is_empty() {
                // Zero-copy handoff: swap buffers instead
                // of copying, recycling the caller's spare
                // capacity into `recv_buf` for the next
                // packet burst.
                core::mem::swap(out, &mut st.recv_buf);
                st.recv_buf.clear();
            } else {
                out.extend_from_slice(&st.recv_buf);
                st.recv_buf.clear();
            }
            let fin = st.recv_fin;
            self.flow_on_read(stream.0, n);
            (n, fin)
        } else {
            (0, false)
        }
    }

    /// [`read_stream`](Self::read_stream) taking at most `max`
    /// bytes; the rest stays buffered and keeps holding the
    /// peer's credit. `fin` is `true` only once every byte of a
    /// finished stream was taken.
    pub fn read_stream_max(
        &mut self,
        stream: StreamId,
        out: &mut Vec<u8>,
        max: usize,
    ) -> (usize, bool) {
        let Some(st) = self.streams.get_mut(&stream.0) else {
            return (0, false);
        };
        if st.recv_buf.len() <= max {
            return self.read_stream(stream, out);
        }
        out.extend_from_slice(&st.recv_buf[..max]);
        st.recv_buf.drain(..max);
        self.flow_on_read(stream.0, max);
        (max, false)
    }
}
