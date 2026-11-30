//! Per-stream send/receive buffers and the span helpers the
//! connection uses for stream and CRYPTO reassembly.

use crate::Error;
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
    /// A frame naming the stream has gone out or come in, so
    /// the peer may know it (for one of our streams: it is
    /// open on the wire).
    pub(crate) opened: bool,
    /// Counted in the connection's `closed_unfinal_ours`.
    pub(crate) unfinal_counted: bool,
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
    /// The entry may go: everything acknowledged, and no
    /// RESET_STREAM still waiting to open the stream (the
    /// entry is what lets that frame wait for its turn).
    pub(crate) fn reapable(&self) -> bool {
        self.fully_acked() && (self.opened || !self.reset_sent)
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

/// Offset-aware reassembly for CRYPTO and stream data:
/// append the newly contiguous bytes (after trimming what the
/// prefix already covers) to `out`, advancing `recv_offset`;
/// park out-of-order segments in `oob` until the prefix
/// reaches them.
///
/// Parked segments are merged where they overlap or touch,
/// so their bytes stay within the span the sender may cover
/// (the flow-control window for streams) and their count is
/// the number of holes. A peer that leaves more than
/// `max_parked` holes is refused, since each segment costs a
/// map node and an allocation beyond its bytes.
///
/// # Errors
/// [`Error::FlowControl`] past `max_parked` segments.
pub(crate) fn crypto_accept(
    recv_offset: &mut u64,
    oob: &mut BTreeMap<u64, Vec<u8>>,
    offset: u64,
    data: &[u8],
    out: &mut Vec<u8>,
    max_parked: usize,
) -> Result<(), Error> {
    let end = offset + data.len() as u64;
    if end <= *recv_offset {
        // Entirely a duplicate.
        return Ok(());
    }
    if offset > *recv_offset {
        // A hole before this segment — park it.
        park(oob, offset, data);
        if oob.len() > max_parked {
            return Err(Error::FlowControl);
        }
        return Ok(());
    }
    // Bytes already received win over a later copy (RFC 9000
    // §2.2: received data can be discarded), whether they sit
    // in the prefix or in a parked segment; the new frame only
    // fills the gaps between parked segments.
    let mut cur = *recv_offset;
    loop {
        while let Some((&s, _)) = oob.first_key_value() {
            if s > cur {
                break;
            }
            let (s, seg) = oob.pop_first().expect("checked first");
            let seg_end = s + seg.len() as u64;
            if seg_end > cur {
                out.extend_from_slice(&seg[(cur - s) as usize..]);
                cur = seg_end;
            }
        }
        if cur >= end {
            break;
        }
        let stop = oob.first_key_value().map_or(end, |(&s, _)| s.min(end));
        out.extend_from_slice(&data[(cur - offset) as usize..(stop - offset) as usize]);
        cur = stop;
    }
    *recv_offset = cur;
    Ok(())
}

/// Park `[offset, offset + len)`, merged with every parked
/// segment it overlaps or touches; where they overlap the
/// parked bytes are kept. Merging appends to the left
/// segment's buffer, so each byte is copied a bounded number
/// of times.
fn park(oob: &mut BTreeMap<u64, Vec<u8>>, offset: u64, data: &[u8]) {
    let end = offset + data.len() as u64;
    let left = oob
        .range(..=offset)
        .next_back()
        .map(|(&s, v)| (s, s + v.len() as u64))
        .filter(|&(_, e)| e >= offset);
    let (start, mut seg) = match left {
        Some((_, e)) if e >= end => return,
        Some((s, _)) => (s, oob.remove(&s).expect("found above")),
        None => (offset, Vec::new()),
    };
    let mut cur = start + seg.len() as u64;
    loop {
        let next = oob
            .range(cur..)
            .next()
            .map(|(&s, _)| s)
            .filter(|&s| s <= end);
        let stop = next.unwrap_or(end);
        if stop > cur {
            seg.extend_from_slice(&data[(cur - offset) as usize..(stop - offset) as usize]);
        }
        let Some(s) = next else {
            break;
        };
        let v = oob.remove(&s).expect("found above");
        cur = s + v.len() as u64;
        seg.extend_from_slice(&v);
    }
    oob.insert(start, seg);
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
    use alloc::vec;

    #[test]
    fn overlapping_out_of_order_segments_are_stored_once() {
        let (mut off, mut oob, mut out) = (0u64, BTreeMap::new(), Vec::new());
        let data: Vec<u8> = (0..=255).collect();
        // the same 100-byte span sent 1000 times at shifting offsets
        for i in 0..1000u64 {
            let o = 10 + i % 50;
            crypto_accept(
                &mut off,
                &mut oob,
                o,
                &data[o as usize..o as usize + 100],
                &mut out,
                64,
            )
            .expect("within the segment cap");
        }
        let stored: usize = oob.values().map(Vec::len).sum();
        assert_eq!(stored, 149);
        let mut spans: Vec<(u64, u64)> =
            oob.iter().map(|(&s, v)| (s, s + v.len() as u64)).collect();
        spans.dedup();
        assert!(spans.windows(2).all(|w| w[0].1 <= w[1].0));
        // a covering segment fills the holes only, then the prefix pulls all through
        crypto_accept(&mut off, &mut oob, 5, &data[5..200], &mut out, 64).unwrap();
        crypto_accept(&mut off, &mut oob, 0, &data[..5], &mut out, 64).unwrap();
        assert_eq!(out, &data[..200]);
        assert!(oob.is_empty());
    }

    #[test]
    fn the_first_copy_of_a_byte_wins_over_a_later_one() {
        let (mut off, mut oob, mut out) = (0u64, BTreeMap::new(), Vec::new());
        crypto_accept(&mut off, &mut oob, 10, &[b'a'; 10], &mut out, 64).unwrap();
        // a later parked copy overlapping it keeps the parked bytes
        crypto_accept(&mut off, &mut oob, 15, &[b'c'; 10], &mut out, 64).unwrap();
        // an in-order frame covering both fills only the gaps
        crypto_accept(&mut off, &mut oob, 0, &[b'b'; 30], &mut out, 64).unwrap();
        let mut want = vec![b'b'; 10];
        want.extend_from_slice(&[b'a'; 10]);
        want.extend_from_slice(&[b'c'; 5]);
        want.extend_from_slice(&[b'b'; 5]);
        assert_eq!(out, want);
        assert_eq!(off, 30);
        assert!(oob.is_empty());
    }

    #[test]
    fn a_peer_splitting_the_window_into_tiny_segments_is_refused() {
        let (mut off, mut oob, mut out) = (0u64, BTreeMap::new(), Vec::new());
        for i in 0..64u64 {
            crypto_accept(&mut off, &mut oob, 2 + 2 * i, b"x", &mut out, 64).unwrap();
        }
        assert_eq!(
            crypto_accept(&mut off, &mut oob, 1000, b"x", &mut out, 64),
            Err(Error::FlowControl)
        );
    }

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
