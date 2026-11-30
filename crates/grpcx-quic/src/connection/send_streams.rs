//! New STREAM data into a 1-RTT packet, within the peer's
//! stream-count, stream and connection credit.

use super::flow::ConnFlow;
use super::stream_ids::is_local;
use super::{Connection, FRAME_OVERHEAD, RetransmitSpan};
use crate::Error;
use crate::initial::Side;
use crate::stream_state::StreamState;
use crate::wire::is_pseudo_stream;
use alloc::vec::Vec;

impl Connection {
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
            // past the peer's stream count: held until MAX_STREAMS
            if is_local(side, *sid) && !self.stream_ids.may_send(*sid) {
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
