//! Control frames and new STREAM data into a 1-RTT packet,
//! within the peer's stream-count, stream and connection
//! credit.

use super::flow::ConnFlow;
use super::stream_ids::{StreamIds, is_local};
use super::{Connection, FRAME_OVERHEAD, RetransmitSpan};
use crate::Error;
use crate::frame::Frame;
use crate::frame::encode_frame;
use crate::initial::Side;
use crate::stream_state::StreamState;
use crate::wire::is_pseudo_stream;
use alloc::vec::Vec;

/// Our streams with no STREAM frame sent yet wait while this
/// many of our reclaimed streams still lack the peer's final
/// size, so those records stay bounded when the peer never
/// sends one (the same count we let the peer open by default).
const MAX_RECLAIMED_OURS: u64 = crate::transport_params::DEFAULT_MAX_STREAMS_BIDI;

impl Connection {
    /// Append the owed control frames (RESET_STREAM,
    /// STOP_SENDING, credit) that fit, removing them from the
    /// queue; recorded per packet and re-queued on loss. A
    /// frame for one of our streams past the peer's stream
    /// limit stays queued until MAX_STREAMS covers it: the
    /// stream id is not open on the wire yet (RFC 9000 §4.6).
    pub(super) fn push_ctrl_frames(
        &mut self,
        packet: &mut Vec<u8>,
        header_len: usize,
    ) -> Result<Vec<Frame>, Error> {
        let mut sent = Vec::new();
        let mut i = 0;
        while i < self.pending_ctrl.len() {
            if (packet.len() - header_len) + FRAME_OVERHEAD >= self.one_rtt_plaintext_budget {
                break;
            }
            let f = &self.pending_ctrl[i];
            if let Some(sid) = ctrl_stream(f)
                && is_local(self.side, sid)
                && !self.stream_ids.may_send(sid)
            {
                i += 1;
                continue;
            }
            encode_frame(f, packet)?;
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
            if is_local(side, *sid) && held(&self.stream_ids, &self.flow, *sid, st) {
                continue;
            }
            let room = budget - (packet.len() - header_len) - FRAME_OVERHEAD;
            let Some((take, fin)) = next_chunk(st, *sid, side, &self.flow, room) else {
                continue;
            };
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

/// Whether our stream `sid` may not send yet: past the peer's
/// stream count (until MAX_STREAMS), or a new bidi stream while
/// too many of ours still lack the peer's final size.
fn held(ids: &StreamIds, flow: &ConnFlow, sid: u64, st: &StreamState) -> bool {
    let unopened = st.sent_offset == 0 && !st.fin_sent_on_wire && sid & 2 == 0;
    !ids.may_send(sid) || (unopened && flow.reclaimed_ours >= MAX_RECLAIMED_OURS)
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
