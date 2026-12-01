//! Backpressure on request streams: how much a request's body
//! may hold before QUIC stops being read for it, how much its
//! send side takes now, and a look at its headers that leaves
//! them for `read_headers`.

use super::Connection;
use crate::{Header, RequestStream};
use grpcx_quic::StreamId;

impl Connection {
    /// Stop taking bytes from QUIC for `stream` while `cap` or
    /// more body bytes wait for [`read_data`](Self::read_data).
    /// The unread bytes then hold the stream's receive credit, so
    /// a peer that keeps sending is stopped by flow control. A
    /// HEADERS frame declaring more than `cap` resets the stream
    /// (`H3_EXCESSIVE_LOAD`) before it is buffered; the connection's
    /// other requests go on. Off (unbounded) by default.
    pub fn set_request_body_cap(&mut self, stream: &RequestStream, cap: usize) {
        if let Some(st) = self.requests.get_mut(&stream.sid.0) {
            st.body_cap = Some(cap);
        }
    }

    /// Bytes `stream` accepts now before its send buffer is full,
    /// see [`grpcx_quic::QuicConnection::stream_send_capacity`].
    pub fn request_send_capacity(&self, stream: &RequestStream) -> usize {
        self.quic.stream_send_capacity(stream.sid)
    }

    /// [`request_send_capacity`](Self::request_send_capacity) for a
    /// raw stream.
    pub fn raw_send_capacity(&self, sid: StreamId) -> usize {
        self.quic.stream_send_capacity(sid)
    }

    /// The request or response headers of `stream` once decoded,
    /// without consuming them.
    pub fn peek_headers(&self, stream: &RequestStream) -> Option<&[Header]> {
        let st = self.requests.get(&stream.sid.0)?;
        if st.headers_dispatched {
            return None;
        }
        st.received_headers.as_deref()
    }

    /// Bytes of `stream` taken from QUIC but not parsed yet: a
    /// frame header, or a HEADERS frame still arriving (tests).
    #[doc(hidden)]
    pub fn unparsed_request_bytes(&self, stream: &RequestStream) -> usize {
        self.requests
            .get(&stream.sid.0)
            .map_or(0, |st| st.in_buf.len())
    }

    /// `false` once `stream` was closed or reset.
    pub fn request_exists(&self, stream: &RequestStream) -> bool {
        self.requests.contains_key(&stream.sid.0)
    }
}
