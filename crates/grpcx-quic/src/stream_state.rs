//! Per-stream send/receive buffers and the span helpers the
//! connection uses for stream and CRYPTO reassembly.

use crate::connection::flow::StreamFlow;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Acknowledged-prefix size worth compacting away.
const COMPACT_MIN: usize = 64 * 1024;

#[derive(Default)]
pub(crate) struct StreamState {
    /// Send buffer: bytes from stream offset `base_offset`
    /// onward. Three cursors partition it —
    /// `[..acked_cursor]` acknowledged (releasable),
    /// `[acked_cursor..send_cursor]` on the wire awaiting
    /// ACK (the retransmit source), `[send_cursor..]` not
    /// yet sent. The buffer is freed wholesale once
    /// everything in it is both sent and acked (no
    /// front-drain memmove on the hot path — see the
    /// `send_cursor` note).
    pub(crate) pending_send: Vec<u8>,
    /// Stream offset of `pending_send[0]`.
    pub(crate) base_offset: u64,
    /// Contiguously-acknowledged prefix (index).
    pub(crate) acked_cursor: usize,
    /// Acknowledged spans beyond the contiguous prefix
    /// (stream-offset space, merged, ascending) — filled
    /// by out-of-order ACKs, drained into `acked_cursor`
    /// as the holes close.
    pub(crate) acked_ranges: Vec<(u64, u64)>,
    /// Read cursor into `pending_send` — the unsent bytes
    /// are `pending_send[send_cursor..]`. Draining from the
    /// FRONT of a Vec memmoves the whole tail every time;
    /// on a 64 KiB send that was ~60 datagrams x ~60 KiB of
    /// shifting (O(n^2), ~2 MB of pure memmove per call —
    /// the single hottest line in the 64 KiB profile).
    pub(crate) send_cursor: usize,
    pub(crate) sent_offset: u64,
    pub(crate) sent_fin: bool,
    pub(crate) fin_sent_on_wire: bool,
    /// The sent FIN has been acknowledged.
    pub(crate) fin_acked: bool,
    pub(crate) recv_buf: Vec<u8>,
    /// Stream offset one past the last byte delivered into
    /// `recv_buf` (the contiguous receive prefix).
    pub(crate) recv_offset: u64,
    /// Out-of-order received segments (start offset →
    /// bytes), waiting for the prefix to catch up.
    pub(crate) recv_oob: BTreeMap<u64, Vec<u8>>,
    /// Final stream size (offset one past the last byte),
    /// learned from a FIN-bearing frame.
    pub(crate) fin_offset: Option<u64>,
    pub(crate) recv_fin: bool,
    /// Soft-close marker (v1.3): the owner is done with
    /// the stream; the entry is reaped once the send queue
    /// fully drains onto the wire AND every sent byte
    /// (and the FIN) is acknowledged — reaping earlier
    /// would discard the retransmit source.
    pub(crate) closing: bool,
    /// We reset our send side (RESET_STREAM queued/sent —
    /// eager cancel, 1.9): no further STREAM frames go
    /// out, retransmit spans are purged.
    pub(crate) reset_sent: bool,
    /// The peer reset their send side (RESET_STREAM
    /// received): recv state dropped, late data ignored.
    pub(crate) peer_reset: bool,
    /// Flow-control credit both ways.
    pub(crate) fc: StreamFlow,
}

impl StreamState {
    pub(crate) fn send_is_empty(&self) -> bool {
        self.pending_send.len() == self.send_cursor
    }
    pub(crate) fn send_pending_len(&self) -> usize {
        self.pending_send.len() - self.send_cursor
    }
    /// Everything ever queued is sent and acknowledged
    /// (including the FIN if one was sent).
    pub(crate) fn fully_acked(&self) -> bool {
        self.send_is_empty()
            && self.acked_cursor == self.pending_send.len()
            && (!self.sent_fin || self.fin_acked)
    }
    /// Record `[start, end)` (stream offsets) as
    /// acknowledged; advance the contiguous prefix and
    /// release the buffer when everything is through.
    pub(crate) fn ack_span(&mut self, start: u64, end: u64) {
        if end <= start {
            return;
        }
        merge_span(&mut self.acked_ranges, start, end);
        // Drain ranges into the contiguous prefix.
        let mut prefix = self.base_offset + self.acked_cursor as u64;
        while let Some(&(s, e)) = self.acked_ranges.first() {
            if s > prefix {
                break;
            }
            prefix = prefix.max(e);
            self.acked_ranges.remove(0);
        }
        self.acked_cursor = (prefix - self.base_offset) as usize;
        // Fully sent + fully acked → release the buffer.
        if self.send_is_empty() && self.acked_cursor == self.pending_send.len() {
            self.base_offset += self.pending_send.len() as u64;
            self.pending_send.clear();
            self.send_cursor = 0;
            self.acked_cursor = 0;
        }
        // A stream that never fully drains (a long-lived duplex
        // stream written faster than it is acknowledged) would
        // otherwise keep its acknowledged prefix forever: drop
        // it once it is at least half the buffer, so the
        // memmove stays amortised O(1) per byte.
        if self.acked_cursor >= COMPACT_MIN && self.acked_cursor * 2 >= self.pending_send.len() {
            let n = self.acked_cursor;
            self.pending_send.drain(..n);
            self.base_offset += n as u64;
            self.send_cursor -= n;
            self.acked_cursor = 0;
        }
    }
}

/// Per-level CRYPTO receive reassembly: append the newly
/// contiguous bytes (after trimming what the prefix already
/// covers) to `out`, advancing `recv_offset`; park
/// out-of-order segments in `oob` until the prefix reaches
/// them. The TLS machine then consumes `out` in order.
pub(crate) fn crypto_accept(
    recv_offset: &mut u64,
    oob: &mut BTreeMap<u64, Vec<u8>>,
    offset: u64,
    data: &[u8],
    out: &mut Vec<u8>,
) {
    let end = offset + data.len() as u64;
    if end <= *recv_offset {
        // Entirely a duplicate.
        return;
    }
    if offset > *recv_offset {
        // A hole before this segment — park it.
        oob.insert(offset, data.to_vec());
        return;
    }
    let skip = (*recv_offset - offset) as usize;
    out.extend_from_slice(&data[skip..]);
    *recv_offset = end;
    // Pull any parked segments the prefix now reaches.
    while let Some((&s, _)) = oob.first_key_value() {
        if s > *recv_offset {
            break;
        }
        let (s, seg) = oob.pop_first().expect("checked first");
        let seg_end = s + seg.len() as u64;
        if seg_end > *recv_offset {
            let skip = (*recv_offset - s) as usize;
            out.extend_from_slice(&seg[skip..]);
            *recv_offset = seg_end;
        }
    }
}

/// Merge inclusive-exclusive span `[start, end)` into a
/// sorted, disjoint range list.
pub(crate) fn merge_span(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    let idx = ranges.partition_point(|&(_, e)| e < start);
    let mut start = start;
    let mut end = end;
    while idx < ranges.len() && ranges[idx].0 <= end {
        start = start.min(ranges[idx].0);
        end = end.max(ranges[idx].1);
        ranges.remove(idx);
    }
    ranges.insert(idx, (start, end));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_that_never_drains_drops_its_acknowledged_prefix() {
        let mut st = StreamState::default();
        st.pending_send.extend_from_slice(&[0u8; 200 * 1024]);
        st.send_cursor = 150 * 1024;
        st.ack_span(0, 64 * 1024);
        // below half the buffer: kept
        assert_eq!(st.pending_send.len(), 200 * 1024);
        st.ack_span(64 * 1024, 120 * 1024);
        assert_eq!(st.pending_send.len(), 80 * 1024);
        assert_eq!(st.base_offset, 120 * 1024);
        assert_eq!((st.acked_cursor, st.send_cursor), (0, 30 * 1024));
        st.ack_span(120 * 1024, 150 * 1024);
        assert_eq!(st.acked_cursor, 30 * 1024);
    }
}
