//! Control frames and new STREAM data into a 1-RTT packet,
//! within the peer's stream-count, stream and connection
//! credit, and which of our streams are held back.

use super::flow::ConnFlow;
use super::stream_ids::{StreamIds, is_local};
use super::{Connection, FRAME_OVERHEAD, RetransmitSpan};
use crate::frame::Frame;
use crate::frame::encode_frame;
use crate::initial::Side;
use crate::stream_state::StreamState;
use crate::wire::is_pseudo_stream;
use crate::{Error, StreamId};
use alloc::vec::Vec;

/// Our bidirectional streams open on the wire whose final
/// size the peer has not given (live, or reclaimed with a
/// record) stay at most this many: a new one waits until one
/// of them learns its final size, so the records stay bounded
/// when the peer never sends one (the same count we let the
/// peer open by default).
const MAX_UNFINAL_OURS: u64 = crate::transport_params::DEFAULT_MAX_STREAMS_BIDI;

/// Why one of our streams cannot send yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamBlocked {
    /// The stream id is past the peer's stream limit; it
    /// waits for the peer's MAX_STREAMS (STREAMS_BLOCKED has
    /// been sent).
    PeerStreamLimit,
    /// A new bidirectional stream while 128 of ours lack the
    /// peer's final size; it waits until the peer finishes or
    /// resets one of them.
    PeerWithholdsFinalSizes,
}

impl Connection {
    /// Open the next stream id of ours of one kind.
    pub(super) fn open_local(&mut self, uni: bool) -> StreamId {
        let next = if uni {
            &mut self.next_local_uni_stream_id
        } else {
            &mut self.next_local_bi_stream_id
        };
        let sid = *next;
        *next += 4;
        self.streams.insert(sid, StreamState::default());
        self.note_streams_blocked();
        StreamId(sid)
    }

    /// Queue STREAMS_BLOCKED for each kind whose opened ids
    /// pass the peer's limit (once per limit value).
    pub(super) fn note_streams_blocked(&mut self) {
        let ids = [self.next_local_bi_stream_id, self.next_local_uni_stream_id];
        for next in ids {
            if let Some(f) = self.stream_ids.blocked(next, next) {
                self.pending_ctrl.push(f);
            }
        }
    }

    /// MAX_STREAMS from the peer; still short of our ids, we
    /// say so at the new limit.
    pub(super) fn on_max_streams(&mut self, bidi: bool, max: u64) -> Result<(), Error> {
        self.stream_ids.on_max_streams(bidi, max)?;
        self.note_streams_blocked();
        Ok(())
    }

    /// Why our stream `stream` cannot send yet; `None` when
    /// it can (or the peer's limits are not known yet, or the
    /// stream is unknown or the peer's).
    pub fn stream_blocked(&self, stream: StreamId) -> Option<StreamBlocked> {
        let sid = stream.0;
        if !is_local(self.side, sid) || !self.stream_ids.peer_known() {
            return None;
        }
        let st = self.streams.get(&sid)?;
        // the count costs a scan; only a stream not yet open needs it
        let unfinal = if st.opened { None } else { self.unfinal_ours() };
        held_by(&self.stream_ids, unfinal, sid, st)
    }

    /// The count [`MAX_UNFINAL_OURS`] bounds; `None` when it
    /// cannot reach the bound (no flow control, or too few
    /// streams), which stays true while a packet is built.
    fn unfinal_ours(&self) -> Option<u64> {
        self.flow.local?;
        let upper = self.flow.reclaimed_ours + self.streams.len() as u64;
        if upper < MAX_UNFINAL_OURS {
            return None;
        }
        let side = self.side;
        let live = self
            .streams
            .iter()
            .filter(|&(&sid, st)| {
                is_local(side, sid) && sid & 2 == 0 && st.opened && st.fin_offset.is_none()
            })
            .count();
        Some(self.flow.reclaimed_ours + live as u64)
    }

    /// Append the owed control frames (RESET_STREAM,
    /// STOP_SENDING, credit, STREAMS_BLOCKED) that fit,
    /// removing them from the queue; recorded per packet and
    /// re-queued on loss. A frame for one of our streams
    /// still held back stays queued: it would open the stream
    /// on the wire (RFC 9000 §4.6).
    pub(super) fn push_ctrl_frames(
        &mut self,
        packet: &mut Vec<u8>,
        header_len: usize,
    ) -> Result<Vec<Frame>, Error> {
        let mut sent = Vec::new();
        let mut unfinal: Option<Option<u64>> = None;
        let mut i = 0;
        while i < self.pending_ctrl.len() {
            if (packet.len() - header_len) + FRAME_OVERHEAD >= self.one_rtt_plaintext_budget {
                break;
            }
            if let Some(sid) = ctrl_stream(&self.pending_ctrl[i])
                && is_local(self.side, sid)
            {
                let n = *unfinal.get_or_insert_with(|| self.unfinal_ours());
                let held = match self.streams.get(&sid) {
                    Some(st) => held_by(&self.stream_ids, n, sid, st).is_some(),
                    None => !self.stream_ids.may_send(sid),
                };
                if held {
                    i += 1;
                    continue;
                }
                if let Some(st) = self.streams.get_mut(&sid)
                    && opens(st, sid)
                    && let Some(Some(n)) = unfinal.as_mut()
                {
                    *n += 1;
                }
            }
            encode_frame(&self.pending_ctrl[i], packet)?;
            sent.push(self.pending_ctrl.remove(i));
        }
        Ok(sent)
    }

    /// Append new STREAM frames to `packet` until the budget
    /// or the credit runs out, recording each span sent.
    pub(super) fn push_new_stream_frames(
        &mut self,
        packet: &mut Vec<u8>,
        header_len: usize,
        sent_spans: &mut Vec<RetransmitSpan>,
    ) -> Result<(), Error> {
        let side = self.side;
        let budget = self.one_rtt_plaintext_budget;
        let mut unfinal = self.unfinal_ours();
        for (sid, st) in self.streams.iter_mut() {
            if (packet.len() - header_len) + FRAME_OVERHEAD >= budget {
                break;
            }
            if is_pseudo_stream(*sid) || st.reset_sent {
                continue; // internal, or cancelled: no more STREAM frames
            }
            if st.send_is_empty() && !(st.sent_fin && !st.fin_sent_on_wire) {
                continue;
            }
            if is_local(side, *sid) && held_by(&self.stream_ids, unfinal, *sid, st).is_some() {
                continue;
            }
            let room = budget - (packet.len() - header_len) - FRAME_OVERHEAD;
            let Some((take, fin)) = next_chunk(st, *sid, side, &self.flow, room) else {
                continue;
            };
            if is_local(side, *sid)
                && opens(st, *sid)
                && let Some(n) = unfinal.as_mut()
            {
                *n += 1;
            }
            let offset = st.sent_offset;
            crate::frame::encode_stream_frame_into(
                packet,
                *sid,
                offset,
                &st.pending_send[st.send_cursor..st.send_cursor + take],
                fin,
            )?;
            st.send_cursor += take;
            st.sent_offset += take as u64;
            self.flow.sent += take as u64;
            if fin {
                st.fin_sent_on_wire = true;
            }
            sent_spans.push(RetransmitSpan {
                sid: *sid,
                offset,
                len: take,
                fin,
            });
        }
        Ok(())
    }
}

/// Why our stream `sid` cannot send yet: past the peer's
/// stream count (until MAX_STREAMS), or not open on the wire
/// and bidirectional while `unfinal` is at the bound.
fn held_by(
    ids: &StreamIds,
    unfinal: Option<u64>,
    sid: u64,
    st: &StreamState,
) -> Option<StreamBlocked> {
    if !ids.may_send(sid) {
        return Some(StreamBlocked::PeerStreamLimit);
    }
    let fresh = !st.opened && sid & 2 == 0;
    (fresh && unfinal.is_some_and(|n| n >= MAX_UNFINAL_OURS))
        .then_some(StreamBlocked::PeerWithholdsFinalSizes)
}

/// Mark `st` open on the wire as a frame naming it goes out;
/// `true` when that adds one to the unfinal count.
fn opens(st: &mut StreamState, sid: u64) -> bool {
    let first = !st.opened;
    st.opened = true;
    first && sid & 2 == 0 && st.fin_offset.is_none()
}

pub(super) fn ctrl_stream(f: &Frame) -> Option<u64> {
    match f {
        Frame::ResetStream { stream_id, .. }
        | Frame::StopSending { stream_id, .. }
        | Frame::MaxStreamData { stream_id, .. } => Some(stream_id.0),
        _ => None,
    }
}

/// How many queued bytes of `st` fit in `room` and the
/// credit, and whether the FIN rides along (only on the frame
/// that carries the final byte, or an empty frame once the
/// queue is drained); `None` when nothing can go.
fn next_chunk(
    st: &mut StreamState,
    sid: u64,
    side: Side,
    flow: &ConnFlow,
    room: usize,
) -> Option<(usize, bool)> {
    st.fc.init(sid, side, flow);
    let credit = st.fc.send_room(st.sent_offset).min(flow.send_room());
    let take = st
        .send_pending_len()
        .min(room)
        .min(usize::try_from(credit).unwrap_or(usize::MAX));
    let fin = st.sent_fin && take == st.send_pending_len();
    (take > 0 || fin).then_some((take, fin))
}
