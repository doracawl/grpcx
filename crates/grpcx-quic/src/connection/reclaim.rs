//! Stream frames from the peer that a stream's state forbids,
//! RESET_STREAM, and the end of a stream entry.
//!
//! Every byte the peer sends counts against our connection
//! window, so bytes that arrive for a stream after its entry
//! is gone (late data, a late or answering RESET_STREAM) are
//! counted and their credit returned at once; otherwise a
//! connection that cancels many streams slowly loses its
//! window and stalls.

use super::Connection;
use super::send_streams::recount;
use super::stream_ids::is_local;
use crate::initial::Side;
use crate::stream_state::StreamState;
use crate::{Error, StreamId};

/// What is kept of a reclaimed stream until its final size.
#[derive(Clone, Copy)]
pub(crate) struct Reclaimed {
    /// Bytes counted against the connection window so far.
    pub(crate) counted: u64,
    /// The stream's receive limit.
    pub(crate) limit: u64,
}

impl Connection {
    /// STREAM / RESET_STREAM name a stream the peer sends on:
    /// never one of our unidirectional streams.
    pub(super) fn check_recv_side_frame(&self, sid: u64) -> Result<(), Error> {
        if is_local(self.side, sid) && sid & 2 != 0 {
            return Err(Error::StreamState);
        }
        Ok(())
    }

    /// STOP_SENDING / MAX_STREAM_DATA name a stream we send
    /// on: never a peer unidirectional stream, never one of
    /// our ids we have not opened, never a peer id past the
    /// limit.
    pub(super) fn check_send_side_frame(&self, sid: u64) -> Result<(), Error> {
        if !is_local(self.side, sid) {
            if sid & 2 != 0 {
                return Err(Error::StreamState);
            }
            return self.stream_ids.check_limit(sid);
        }
        if sid >= self.next_local_id(sid) {
            return Err(Error::StreamState);
        }
        Ok(())
    }

    fn next_local_id(&self, sid: u64) -> u64 {
        if sid & 2 != 0 {
            self.next_local_uni_stream_id
        } else {
            self.next_local_bi_stream_id
        }
    }

    /// A stream id with no entry: `Ok(true)` for a new peer
    /// stream, `Ok(false)` for one already reclaimed.
    pub(super) fn admit_stream(&mut self, sid: u64) -> Result<bool, Error> {
        if is_local(self.side, sid) {
            if sid >= self.next_local_id(sid) {
                return Err(Error::StreamState);
            }
            return Ok(false);
        }
        self.stream_ids.admit(sid)
    }

    /// Bytes ending at `end` for a reclaimed stream: count
    /// what is new and return its credit straight away.
    pub(super) fn account_late(&mut self, sid: u64, end: u64, fin: bool) -> Result<(), Error> {
        let Some(local) = self.flow.local else {
            return Ok(());
        };
        let Some(&rec) = self.flow.reclaimed.get(&sid) else {
            // no record: the final size was known, and every
            // byte up to it counted, before the record went
            return Ok(());
        };
        let counted = rec.counted;
        if end > rec.limit {
            return Err(Error::FlowControl);
        }
        if fin && end < counted {
            return Err(Error::FinalSize);
        }
        if end > counted {
            self.flow_count_received(end - counted)?;
            self.flow_conn_consumed(end - counted, local.initial_max_data);
        }
        if fin {
            self.flow.reclaimed.remove(&sid);
            if is_local(self.side, sid) {
                self.flow.reclaimed_ours -= 1;
            }
            self.stream_done(sid);
        } else if let Some(r) = self.flow.reclaimed.get_mut(&sid) {
            r.counted = counted.max(end);
        }
        Ok(())
    }

    /// RESET_STREAM from the peer: its final size counts as
    /// received (the peer charged it to our window) and none
    /// of it will be read.
    pub(super) fn on_reset_frame(&mut self, sid: u64, final_size: u64) -> Result<(), Error> {
        self.check_recv_side_frame(sid)?;
        if let Some(f) = self.recently_reset_final(sid) {
            return self.late_for_reset(f, final_size, true);
        }
        if self.streams.contains_key(&sid) {
            self.flow_on_recv(sid, final_size, true)?;
            self.flow_release_unread(sid);
        } else if self.admit_stream(sid)? {
            // never seen: the stream opens and closes here
            self.reset_unseen(sid, final_size)?;
        } else {
            self.account_late(sid, final_size, true)?;
        }
        self.on_peer_reset_stream(sid, final_size);
        Ok(())
    }

    fn reset_unseen(&mut self, sid: u64, final_size: u64) -> Result<(), Error> {
        self.stream_done(sid);
        let Some(local) = self.flow.local else {
            return Ok(());
        };
        let mut fc = super::flow::StreamFlow::default();
        fc.init(sid, self.side, &self.flow);
        if final_size > fc.recv_max {
            return Err(Error::FlowControl);
        }
        self.flow_count_received(final_size)?;
        self.flow_conn_consumed(final_size, local.initial_max_data);
        Ok(())
    }

    /// Drop all local state for a finished stream (v1.3).
    /// The caller asserts both directions are done — any
    /// late-arriving frames for the id re-register a fresh
    /// (empty) stream entry. Without this, long-lived
    /// connections accumulate one dead `StreamState` per
    /// RPC and every per-stream sweep degrades linearly.
    ///
    /// One of our bidirectional streams closed before anything
    /// named it on the wire is cancelled instead (error code
    /// 0): a higher id of ours going out later opens it for
    /// the peer (RFC 9000 §3.2), and only STOP_SENDING makes
    /// the peer end its side, so without it the stream's
    /// record would never clear.
    pub fn close_stream(&mut self, stream: StreamId) {
        let side = self.side;
        if let Some(st) = self.streams.get(&stream.0)
            && unsent_bidi_of_ours(side, stream.0, st)
        {
            self.cancel_stream(stream, 0);
            self.reap_pending = true;
            return;
        }
        if let Some(st) = self.streams.get_mut(&stream.0) {
            if st.reapable() {
                self.reclaim_stream(stream.0);
            } else {
                // Queued data not yet on the wire (or not
                // yet acknowledged) — mark and let the
                // 1-RTT builder reap once fully acked.
                st.closing = true;
                recount(side, stream.0, st, &mut self.flow.closed_unfinal_ours);
                self.reap_pending = true;
            }
        }
    }

    /// Drop the entry of `sid`: unread bytes return their
    /// credit, and a receive side whose final size is still
    /// to come is remembered for late bytes; the stream is
    /// done (a peer stream re-grants its count) only once
    /// that size is known.
    pub(super) fn reclaim_stream(&mut self, sid: u64) {
        self.flow_release_unread(sid);
        let side = self.side;
        let Some(mut st) = self.streams.remove(&sid) else {
            return;
        };
        if st.unfinal_counted {
            self.flow.closed_unfinal_ours -= 1;
        }
        // our bidirectional streams are reclaimed only once
        // open on the wire (close_stream cancels the others)
        let peer_sends = !is_local(side, sid) || sid & 2 == 0;
        if self.flow.local.is_some() && peer_sends && st.fin_offset.is_none() {
            st.fc.init(sid, side, &self.flow);
            self.flow.reclaimed.insert(
                sid,
                Reclaimed {
                    counted: st.fc.recv_highest,
                    limit: st.fc.recv_max,
                },
            );
            if is_local(side, sid) {
                self.flow.reclaimed_ours += 1;
            }
            return;
        }
        self.stream_done(sid);
    }

    /// `sid` has no entry and a known final size: a peer
    /// stream re-grants its count.
    fn stream_done(&mut self, sid: u64) {
        if !is_local(self.side, sid)
            && let Some(f) = self.stream_ids.on_closed(sid)
        {
            self.pending_ctrl.push(f);
        }
    }

    /// Reclaim soft-closed streams once fully acknowledged
    /// (not merely on the wire: the buffer is the retransmit
    /// source until then).
    pub(super) fn reap_closed_streams(&mut self) {
        if !self.reap_pending {
            return;
        }
        let done: alloc::vec::Vec<u64> = self
            .streams
            .iter()
            .filter(|(_, st)| st.closing && st.reapable())
            .map(|(&sid, _)| sid)
            .collect();
        for sid in done {
            self.reclaim_stream(sid);
        }
        self.reap_pending = self.streams.values().any(|st| st.closing);
    }
}

/// One of our bidirectional streams with nothing sent and
/// nothing queued, neither reset nor yet named on the wire.
fn unsent_bidi_of_ours(side: Side, sid: u64, st: &StreamState) -> bool {
    is_local(side, sid) && sid & 2 == 0 && !st.opened && !st.reset_sent && st.reapable()
}
