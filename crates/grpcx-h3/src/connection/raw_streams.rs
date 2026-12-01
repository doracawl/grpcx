//! Raw-stream surface for WebTransport (RFC 9220) and similar
//! extensions: claim reserved-typed uni streams and WebTransport
//! bidis out of the H/3 request path, open and drive raw streams
//! without H/3 framing, and carry H/3 datagrams.

use super::Connection;
use crate::Error;
use crate::stream::WT_BIDI_SIGNAL;
use crate::varint::{read_varint, varint_len, write_varint};
use alloc::vec::Vec;
use grpcx_quic::StreamId;

impl Connection {
    /// Pop the next peer-initiated **reserved-typed** uni stream
    /// L5 hasn't claimed for its own H/3 use (control / QPACK /
    /// push). Returns `(stream_id, raw_type_code)`. Any post-prefix
    /// bytes that arrived in the same QUIC frame as the type byte
    /// are buffered and retrievable via [`read_stream_raw`]; new
    /// bytes flow through L4 normally.
    ///
    /// 1.1.0 addition; backwards-compatible — existing callers
    /// that don't poll this leave reserved streams sitting on the
    /// queue (no flow-control runaway since v0.5 doesn't carry
    /// stream flow-control).
    ///
    /// [`read_stream_raw`]: Connection::read_stream_raw
    pub fn accept_unknown_uni_stream(&mut self) -> Option<(StreamId, u64)> {
        if self.unknown_uni_pending.is_empty() {
            None
        } else {
            let (sid, type_code) = self.unknown_uni_pending.remove(0);
            Some((StreamId(sid), type_code))
        }
    }

    /// Pop the next peer-initiated bidi stream that opens with
    /// the WebTransport stream signal ([`WT_BIDI_SIGNAL`]) and
    /// claim it out of L5's H/3 request path: [`accept_request`]
    /// never returns it and L5 never decodes H/3 frames on it.
    /// The upper layer owns I/O via [`read_stream_raw`] /
    /// [`write_stream_raw`]; the bytes read back start with the
    /// signal itself.
    ///
    /// Returns `None` when no such bidi has arrived; bidis that
    /// open with an HTTP/3 frame stay with [`accept_request`].
    ///
    /// [`accept_request`]: Connection::accept_request
    /// [`read_stream_raw`]: Connection::read_stream_raw
    /// [`write_stream_raw`]: Connection::write_stream_raw
    pub fn accept_unknown_bi_stream(&mut self) -> Option<StreamId> {
        let i = self
            .incoming_requests
            .iter()
            .position(|&sid| self.bidi_lead(sid) == Some(WT_BIDI_SIGNAL))?;
        Some(StreamId(self.incoming_requests.remove(i)))
    }

    /// Release a raw stream the caller is done with in both
    /// directions (see [`grpcx_quic::QuicConnection::close_stream`]);
    /// a peer stream's count is re-granted once it is reclaimed.
    pub fn close_stream_raw(&mut self, sid: StreamId) {
        self.claimed_uni_buf.remove(&sid.0);
        self.quic.close_stream(sid);
    }

    /// Open a new locally-initiated **raw** uni stream — passes
    /// straight through to L4 [`grpcx_quic::QuicConnection::open_uni`].
    /// No H/3 type byte is written; the caller owns framing.
    ///
    /// 1.1.0 addition for WebTransport's uni stream path.
    pub fn open_uni_raw(&mut self) -> StreamId {
        self.quic.open_uni()
    }

    /// Open a new locally-initiated **raw** bidi stream — passes
    /// straight through to L4 [`grpcx_quic::QuicConnection::open_bi`].
    /// L5 never frames or decodes it (it is not a request).
    ///
    /// 1.1.0 addition for WebTransport's bidi stream path.
    pub fn open_bi_raw(&mut self) -> StreamId {
        self.quic.open_bi()
    }

    /// Drain buffered bytes for `sid` into `out`. Returns
    /// `(total_bytes_read, fin)`. Drains 1.1.0's claim-time buffer
    /// (post-prefix bytes captured for reserved-typed uni) before
    /// falling through to fresh L4 bytes.
    pub fn read_stream_raw(&mut self, sid: StreamId, out: &mut Vec<u8>) -> (usize, bool) {
        let start = out.len();
        if let Some(buf) = self.claimed_uni_buf.remove(&sid.0) {
            out.extend_from_slice(&buf);
        }
        let (_, fin) = self.quic.read_stream(sid, out);
        (out.len() - start, fin)
    }

    /// Write raw bytes to `sid` — passes through to L4
    /// [`grpcx_quic::QuicConnection::write_stream`]. No H/3
    /// framing.
    pub fn write_stream_raw(
        &mut self,
        sid: StreamId,
        data: &[u8],
        fin: bool,
    ) -> Result<usize, grpcx_quic::Error> {
        self.quic.write_stream(sid, data, fin)
    }

    /// Send one H/3 datagram (RFC 9297) on `stream`.
    /// Encodes the leading `[quarter_stream_id varint][payload]`
    /// shape over L4's `send_datagram`. `stream.0` must be on the
    /// 4-stride class boundary (`stream.0 % 4 == 0`); otherwise
    /// returns `Error::Internal`. 1.2.0 addition.
    pub fn send_h3_datagram(&mut self, stream: StreamId, payload: &[u8]) -> Result<(), Error> {
        if !stream.0.is_multiple_of(4) {
            return Err(Error::Internal);
        }
        let quarter = stream.0 / 4;
        let n = varint_len(quarter);
        let mut wire = Vec::with_capacity(n + payload.len());
        let mut tmp = [0u8; 8];
        write_varint(quarter, &mut tmp)?;
        wire.extend_from_slice(&tmp[..n]);
        wire.extend_from_slice(payload);
        self.quic.send_datagram(&wire)?;
        Ok(())
    }

    /// Pop the next inbound H/3 datagram, decoded into
    /// `(stream_id, payload)`. Returns `None` when nothing is
    /// pending or when the next inbound datagram has a malformed
    /// leading varint (silent drop per RFC 9297 §2.1 — malformed
    /// datagrams are non-fatal). 1.2.0 addition.
    pub fn recv_h3_datagram(&mut self) -> Option<(StreamId, Vec<u8>)> {
        let raw = self.quic.recv_datagram()?;
        let mut cursor: &[u8] = &raw;
        let quarter = read_varint(&mut cursor).ok()?;
        let consumed = raw.len() - cursor.len();
        let stream_id = quarter.checked_mul(4)?;
        Some((StreamId(stream_id), raw[consumed..].to_vec()))
    }
}
