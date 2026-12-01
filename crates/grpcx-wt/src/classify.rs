//! Single-session classification of peer-opened WebTransport
//! streams and datagrams (multi-session hosts use
//! [`SessionMux`](crate::SessionMux)).

use crate::varint::read_varint;
use crate::{Error, Session, WT_BIDI_SIGNAL, WT_STREAM_TYPE};
use alloc::vec::Vec;
use grpcx_quic::StreamId;

impl Session {
    /// Drive cross-session stream classification: drain L5's
    /// unknown-stream queues, peek the session-id prefix on each
    /// new candidate, route any matching this session into
    /// [`Session::accept_bi`] / [`Session::accept_uni`].
    ///
    /// Call once per pump cycle on the server side (and on the
    /// client side if expecting server-initiated WT streams).
    /// Idempotent; safe to call when nothing is pending.
    ///
    /// v0.4: single-session deployment. A peer-opened stream
    /// whose session-id doesn't match this session's id reports
    /// [`Error::Internal`] (v0.6 introduces multi-session
    /// dispatch).
    pub fn poll(&mut self, h3: &mut grpcx_h3::Connection) -> Result<(), Error> {
        // Drain L5's queues — these come `pre-typed` for uni
        // (L5 already consumed the `0x54` byte) and untyped for
        // bidi (L5 has no way to classify a bidi's first byte
        // generically). For uni, ignore any reserved type other
        // than 0x54 (v0.4 doesn't know what to do with them; an
        // L7+ owner can claim before us in v1.x).
        while let Some((sid, type_code)) = h3.accept_unknown_uni_stream() {
            if type_code == WT_STREAM_TYPE {
                self.unclassified_uni.entry(sid.0).or_default();
            }
            // Else: silently drop the stream (we never read it).
            // RFC 9114 §6.2.3 forward-compat — non-fatal.
        }
        while let Some(sid) = h3.accept_unknown_bi_stream() {
            self.unclassified_bi.entry(sid.0).or_default();
        }

        // Try to fully classify each unclassified stream.
        let uni_sids: Vec<u64> = self.unclassified_uni.keys().copied().collect();
        for sid in uni_sids {
            let mut new_bytes = Vec::new();
            h3.read_stream_raw(StreamId(sid), &mut new_bytes);
            let buf = self
                .unclassified_uni
                .get_mut(&sid)
                .expect("just-walked sid");
            buf.extend_from_slice(&new_bytes);
            // L5 already peeled the `0x54` type byte; the buffer
            // starts with the session-id varint.
            let mut cursor: &[u8] = buf;
            let parsed = read_varint(&mut cursor);
            if let Ok(session_id) = parsed {
                let consumed = buf.len() - cursor.len();
                if session_id != self.session_id.0 {
                    return Err(Error::Internal);
                }
                let remainder: Vec<u8> = buf[consumed..].to_vec();
                self.unclassified_uni.remove(&sid);
                self.pending_peer_uni.push(sid);
                if !remainder.is_empty() {
                    self.unread_uni.insert(sid, remainder);
                }
            }
            // else: incomplete prefix, wait for more bytes next
            // poll cycle.
        }

        let bi_sids: Vec<u64> = self.unclassified_bi.keys().copied().collect();
        for sid in bi_sids {
            let mut new_bytes = Vec::new();
            h3.read_stream_raw(StreamId(sid), &mut new_bytes);
            let buf = self.unclassified_bi.get_mut(&sid).expect("just-walked sid");
            buf.extend_from_slice(&new_bytes);
            // Bidi: the buffer starts with the full
            // `[0x41 varint][session_id varint]` prefix.
            let mut cursor: &[u8] = buf;
            let type_ = match read_varint(&mut cursor) {
                Ok(v) => v,
                // Truncated — wait for more bytes.
                Err(_) => continue,
            };
            if type_ != WT_BIDI_SIGNAL {
                return Err(Error::BadStreamFrame);
            }
            let session_id = match read_varint(&mut cursor) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if session_id != self.session_id.0 {
                return Err(Error::Internal);
            }
            let consumed = buf.len() - cursor.len();
            let remainder: Vec<u8> = buf[consumed..].to_vec();
            self.unclassified_bi.remove(&sid);
            self.pending_peer_bi.push(sid);
            if !remainder.is_empty() {
                self.unread_bi.insert(sid, remainder);
            }
        }

        // 0.5.0+: drain L5's H/3 datagram queue and route by
        // session id (RFC 9297 + RFC 9220 §5).
        while let Some((stream_id, payload)) = h3.recv_h3_datagram() {
            if stream_id.0 != self.session_id.0 {
                return Err(Error::Internal);
            }
            self.inbound_datagrams.push(payload);
        }

        self.poll_bootstrap_capsules(h3)?;

        Ok(())
    }
}
