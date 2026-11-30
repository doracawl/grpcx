//! Stream-count limits (RFC 9000 §4.6) both ways, and the
//! record of which peer stream ids have been opened.
//!
//! The limit we announce is a window: each peer stream we
//! reclaim re-grants one once its final size is known, in
//! MAX_STREAMS steps of half the window. The limit the peer
//! announces holds back our streams past it until a
//! MAX_STREAMS raises it; meanwhile we send STREAMS_BLOCKED
//! once per limit value (§19.14).

use crate::Error;
use crate::frame::Frame;
use crate::initial::Side;
use crate::transport_params::{MAX_STREAM_COUNT, TransportParams};
use alloc::collections::BTreeSet;

/// Limit on implicitly opened peer stream ids remembered at
/// once when no stream limit is announced (a peer jumping
/// further ahead is a protocol error).
const MAX_STREAM_GAPS: usize = 1024;

/// Index 0 = bidirectional, 1 = unidirectional.
fn kind(sid: u64) -> usize {
    ((sid >> 1) & 1) as usize
}

/// Whether `sid` is a stream `side` opens.
pub(crate) fn is_local(side: Side, sid: u64) -> bool {
    (sid & 1)
        == match side {
            Side::Client => 0,
            Side::Server => 1,
        }
}

pub(crate) struct StreamIds {
    /// Next unseen peer id per kind, stored as `id + 4` so 0
    /// means none seen.
    next: [u64; 2],
    /// Peer ids below `next` not seen yet (RFC 9000 §3.2:
    /// opening a stream implicitly opens every lower one of
    /// its kind).
    gaps: BTreeSet<u64>,
    /// Streams the peer may open in total (`u64::MAX` = no
    /// limit announced).
    local_max: [u64; 2],
    local_window: [u64; 2],
    /// Peer streams reclaimed so far.
    closed: [u64; 2],
    /// Streams the peer lets us open in total.
    peer_max: [u64; 2],
    /// The peer's limits are known (before that nothing of
    /// ours goes out, and no STREAMS_BLOCKED either).
    peer_known: bool,
    /// The peer limit our last STREAMS_BLOCKED named.
    blocked_at: [Option<u64>; 2],
}

impl StreamIds {
    pub(crate) fn new(local: Option<TransportParams>) -> Self {
        let window = local.map_or([u64::MAX; 2], |p| {
            [p.initial_max_streams_bidi, p.initial_max_streams_uni]
        });
        StreamIds {
            next: [0; 2],
            gaps: BTreeSet::new(),
            local_max: window,
            local_window: window,
            closed: [0; 2],
            peer_max: [0; 2],
            peer_known: false,
            blocked_at: [None; 2],
        }
    }

    /// A peer stream id with no entry. `Ok(true)` = a new
    /// stream; `Ok(false)` = an id already opened and since
    /// reclaimed.
    ///
    /// # Errors
    /// [`Error::StreamLimit`] past the count we allowed.
    pub(crate) fn admit(&mut self, sid: u64) -> Result<bool, Error> {
        let k = kind(sid);
        if sid >> 2 >= self.local_max[k] {
            return Err(Error::StreamLimit);
        }
        let next = if self.next[k] == 0 {
            sid & 3
        } else {
            self.next[k] - 4
        };
        if sid < next {
            return Ok(self.gaps.remove(&sid));
        }
        let mut gap = next;
        while gap < sid {
            if self.gaps.len() >= MAX_STREAM_GAPS {
                return Err(Error::StreamLimit);
            }
            self.gaps.insert(gap);
            gap += 4;
        }
        self.next[k] = sid + 8;
        Ok(true)
    }

    /// A peer stream frame that only references `sid`
    /// (STOP_SENDING, MAX_STREAM_DATA) must still be inside
    /// the limit.
    pub(crate) fn check_limit(&self, sid: u64) -> Result<(), Error> {
        if sid >> 2 >= self.local_max[kind(sid)] {
            return Err(Error::StreamLimit);
        }
        Ok(())
    }

    /// A peer stream was reclaimed: the MAX_STREAMS to send,
    /// if the remaining allowance fell to half the window.
    pub(crate) fn on_closed(&mut self, sid: u64) -> Option<Frame> {
        let k = kind(sid);
        self.closed[k] += 1;
        let window = self.local_window[k];
        if window == u64::MAX || self.local_max[k].saturating_sub(self.closed[k]) > window / 2 {
            return None;
        }
        self.local_max[k] = (self.closed[k] + window).min(MAX_STREAM_COUNT);
        Some(Frame::MaxStreams {
            bidi: k == 0,
            max: self.local_max[k],
        })
    }

    /// The peer's announced limits (`None`: no limit).
    pub(crate) fn set_peer(&mut self, peer: Option<TransportParams>) {
        self.peer_max = peer.map_or([u64::MAX; 2], |p| {
            [p.initial_max_streams_bidi, p.initial_max_streams_uni]
        });
        self.peer_known = true;
    }

    pub(crate) fn peer_known(&self) -> bool {
        self.peer_known
    }

    /// The STREAMS_BLOCKED to send when our ids of `sid`'s
    /// kind, opened up to `next` (exclusive), pass the peer's
    /// limit and no STREAMS_BLOCKED named that limit yet.
    pub(crate) fn blocked(&mut self, sid: u64, next: u64) -> Option<Frame> {
        let k = kind(sid);
        let limit = self.peer_max[k];
        if !self.peer_known || next >> 2 <= limit || self.blocked_at[k] == Some(limit) {
            return None;
        }
        self.blocked_at[k] = Some(limit);
        Some(Frame::StreamsBlocked {
            bidi: k == 0,
            stream_limit: limit,
        })
    }

    /// MAX_STREAMS from the peer.
    ///
    /// # Errors
    /// [`Error::BadFrame`] above 2^60 (RFC 9000 §19.11).
    pub(crate) fn on_max_streams(&mut self, bidi: bool, max: u64) -> Result<(), Error> {
        if max > MAX_STREAM_COUNT {
            return Err(Error::BadFrame);
        }
        let k = usize::from(!bidi);
        self.peer_max[k] = self.peer_max[k].max(max);
        Ok(())
    }

    /// Whether our stream `sid` is inside the peer's limit.
    pub(crate) fn may_send(&self, sid: u64) -> bool {
        sid >> 2 < self.peer_max[kind(sid)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limited(bidi: u64, uni: u64) -> StreamIds {
        StreamIds::new(Some(TransportParams {
            initial_max_streams_bidi: bidi,
            initial_max_streams_uni: uni,
            ..TransportParams::default()
        }))
    }

    #[test]
    fn peer_stream_ids_drop_reclaimed_ids_and_keep_implicit_ones() {
        let mut ids = StreamIds::new(None);
        assert_eq!(ids.admit(0), Ok(true));
        assert_eq!(ids.admit(0), Ok(false));
        // 12 implicitly opens 4 and 8
        assert_eq!(ids.admit(12), Ok(true));
        assert_eq!(ids.admit(8), Ok(true));
        assert_eq!(ids.admit(8), Ok(false));
        assert_eq!(ids.admit(4), Ok(true));
        // uni ids are a separate sequence
        assert_eq!(ids.admit(2), Ok(true));
        assert_eq!(ids.admit(2), Ok(false));
        assert_eq!(ids.admit(4 * 5000), Err(Error::StreamLimit));
    }

    #[test]
    fn a_peer_past_the_announced_count_is_a_stream_limit_error() {
        let mut ids = limited(2, 1);
        assert_eq!(ids.admit(0), Ok(true));
        assert_eq!(ids.admit(4), Ok(true));
        assert_eq!(ids.admit(8), Err(Error::StreamLimit));
        assert_eq!(ids.check_limit(8), Err(Error::StreamLimit));
        assert_eq!(ids.admit(2), Ok(true));
        assert_eq!(ids.admit(6), Err(Error::StreamLimit));
    }

    #[test]
    fn reclaimed_streams_re_grant_the_count_in_half_window_steps() {
        let mut ids = limited(4, 4);
        for sid in [0, 4, 8, 12] {
            assert_eq!(ids.admit(sid), Ok(true));
        }
        assert_eq!(ids.on_closed(0), None);
        assert_eq!(
            ids.on_closed(4),
            Some(Frame::MaxStreams { bidi: true, max: 6 })
        );
        assert_eq!(ids.admit(16), Ok(true));
        assert_eq!(ids.admit(20), Ok(true));
        assert_eq!(ids.admit(24), Err(Error::StreamLimit));
    }

    #[test]
    fn our_streams_wait_for_the_peer_limit() {
        let mut ids = StreamIds::new(None);
        assert!(!ids.may_send(0));
        ids.set_peer(Some(TransportParams {
            initial_max_streams_bidi: 1,
            ..TransportParams::default()
        }));
        assert!(ids.may_send(0) && !ids.may_send(4));
        assert_eq!(ids.on_max_streams(true, 2), Ok(()));
        assert!(ids.may_send(4) && !ids.may_send(8));
        assert_eq!(
            ids.on_max_streams(true, MAX_STREAM_COUNT + 1),
            Err(Error::BadFrame)
        );
    }
}
