//! Stream and connection flow control (RFC 9000 §4).
//!
//! Credit comes from the transport parameters each side
//! passed at construction. Parameters that do not decode as
//! RFC 9000 transport parameters switch flow control off for
//! that direction (the pre-flow-control behaviour), so a peer
//! built against opaque parameter bytes keeps working.
//!
//! Receive credit is re-granted only for bytes the
//! application has read, in steps of half a window, so an
//! application that stops reading stops the peer within one
//! window and the receive buffers stay bounded.

use super::Connection;
use crate::frame::Frame;
use crate::initial::Side;
use crate::transport_params::TransportParams;
use crate::{Error, StreamId};

/// Default cap on bytes one stream holds in its send buffer
/// (queued plus sent-but-unacknowledged) before
/// [`Connection::stream_send_capacity`] reports zero.
pub const DEFAULT_STREAM_SEND_BUFFER: usize = 256 * 1024;

/// Peer parameters as learnt from the handshake.
#[derive(Clone, Copy)]
pub(crate) enum PeerParams {
    /// Not yet available from TLS.
    Unknown,
    /// Opaque bytes: the peer does no flow control.
    Unlimited,
    Known(TransportParams),
}

/// Connection-wide flow state.
pub(crate) struct ConnFlow {
    pub(crate) local: Option<TransportParams>,
    pub(crate) peer: PeerParams,
    pub(crate) recv_max: u64,
    pub(crate) recv_consumed: u64,
    pub(crate) recv_highest: u64,
    pub(crate) send_max: u64,
    pub(crate) sent: u64,
    pub(crate) send_buffer: usize,
}

impl ConnFlow {
    pub(crate) fn new(local_params: &[u8]) -> Self {
        let local = TransportParams::decode(local_params).ok();
        ConnFlow {
            local,
            peer: PeerParams::Unknown,
            recv_max: local.map_or(u64::MAX, |p| p.initial_max_data),
            recv_consumed: 0,
            recv_highest: 0,
            send_max: 0,
            sent: 0,
            send_buffer: DEFAULT_STREAM_SEND_BUFFER,
        }
    }

    /// Connection credit left for new stream bytes.
    pub(crate) fn send_room(&self) -> u64 {
        match self.peer {
            PeerParams::Unknown => 0,
            PeerParams::Unlimited => u64::MAX,
            PeerParams::Known(_) => self.send_max.saturating_sub(self.sent),
        }
    }
}

/// Per-stream flow state, filled lazily on first use (stream
/// entries are created in many places by `or_default`).
#[derive(Default)]
pub(crate) struct StreamFlow {
    recv_ready: bool,
    send_ready: bool,
    pub(crate) send_max: u64,
    pub(crate) recv_max: u64,
    recv_window: u64,
    pub(crate) recv_consumed: u64,
    pub(crate) recv_highest: u64,
}

impl StreamFlow {
    /// Initialise from the parameters (no-op once done; the
    /// send side waits until the peer's parameters are known).
    pub(crate) fn init(&mut self, sid: u64, side: Side, conn: &ConnFlow) {
        let ours = (sid & 1)
            == match side {
                Side::Client => 0,
                Side::Server => 1,
            };
        let uni = sid & 2 != 0;
        if !self.recv_ready {
            self.recv_window = match conn.local {
                None => u64::MAX,
                Some(p) if uni => p.initial_max_stream_data_uni,
                Some(p) if ours => p.initial_max_stream_data_bidi_local,
                Some(p) => p.initial_max_stream_data_bidi_remote,
            };
            self.recv_max = self.recv_window;
            self.recv_ready = true;
        }
        if !self.send_ready && !matches!(conn.peer, PeerParams::Unknown) {
            // a MAX_STREAM_DATA may already have raised send_max
            self.send_max = self.send_max.max(match conn.peer {
                PeerParams::Known(p) if uni => p.initial_max_stream_data_uni,
                PeerParams::Known(p) if ours => p.initial_max_stream_data_bidi_remote,
                PeerParams::Known(p) => p.initial_max_stream_data_bidi_local,
                _ => u64::MAX,
            });
            self.send_ready = true;
        }
    }

    /// Stream credit left for new bytes at `sent_offset`.
    pub(crate) fn send_room(&self, sent_offset: u64) -> u64 {
        if !self.send_ready {
            return 0;
        }
        self.send_max.saturating_sub(sent_offset)
    }
}

impl Connection {
    /// Learn the peer's parameters once TLS has them.
    pub(super) fn resolve_peer_params(&mut self) {
        if !matches!(self.flow.peer, PeerParams::Unknown) {
            return;
        }
        let Some(raw) = self.endpoint.peer_transport_params() else {
            return;
        };
        self.flow.peer = match TransportParams::decode(&raw) {
            Ok(p) => {
                self.flow.send_max = self.flow.send_max.max(p.initial_max_data);
                PeerParams::Known(p)
            }
            Err(_) => PeerParams::Unlimited,
        };
    }

    /// Admit received stream bytes ending at `end`: a peer
    /// that overruns the credit we granted is a connection
    /// error (FLOW_CONTROL_ERROR, RFC 9000 §4.1).
    pub(super) fn flow_on_recv(&mut self, sid: u64, end: u64) -> Result<(), Error> {
        self.resolve_peer_params();
        let side = self.side;
        let st = self.streams.entry(sid).or_default();
        st.fc.init(sid, side, &self.flow);
        if end <= st.fc.recv_highest {
            return Ok(());
        }
        if self.flow.local.is_some() && end > st.fc.recv_max {
            return Err(Error::FlowControl);
        }
        self.flow.recv_highest += end - st.fc.recv_highest;
        st.fc.recv_highest = end;
        if self.flow.recv_highest > self.flow.recv_max {
            return Err(Error::FlowControl);
        }
        Ok(())
    }

    /// The application took `n` bytes of `sid`: re-grant
    /// credit once half a window has been read.
    pub(super) fn flow_on_read(&mut self, sid: u64, n: usize) {
        if n == 0 {
            return;
        }
        let Some(local) = self.flow.local else {
            return;
        };
        let Some(st) = self.streams.get_mut(&sid) else {
            return;
        };
        st.fc.recv_consumed += n as u64;
        let fc = &mut st.fc;
        if fc.recv_ready && !st.recv_fin && fc.recv_max - fc.recv_consumed < fc.recv_window / 2 {
            fc.recv_max = fc.recv_consumed + fc.recv_window;
            self.pending_ctrl.push(Frame::MaxStreamData {
                stream_id: StreamId(sid),
                max_data: fc.recv_max,
            });
        }
        self.flow_conn_consumed(n as u64, local.initial_max_data);
    }

    fn flow_conn_consumed(&mut self, n: u64, window: u64) {
        let f = &mut self.flow;
        f.recv_consumed += n;
        if f.recv_max - f.recv_consumed < window / 2 {
            f.recv_max = f.recv_consumed + window;
            self.pending_ctrl.push(Frame::MaxData(f.recv_max));
        }
    }

    /// Bytes of `sid` that arrived but will never be read
    /// (stream closed, cancelled or reset) stop counting
    /// against the connection window.
    pub(super) fn flow_release_unread(&mut self, sid: u64) {
        let Some(local) = self.flow.local else {
            return;
        };
        let Some(st) = self.streams.get_mut(&sid) else {
            return;
        };
        let unread = st.fc.recv_highest - st.fc.recv_consumed;
        st.fc.recv_consumed = st.fc.recv_highest;
        if unread > 0 {
            self.flow_conn_consumed(unread, local.initial_max_data);
        }
    }

    /// RESET_STREAM from the peer: its final size counts as
    /// received (the peer charged it to our window), and none of
    /// it will be read.
    pub(super) fn flow_on_reset(&mut self, sid: u64, final_size: u64) {
        let Some(st) = self.streams.get_mut(&sid) else {
            return;
        };
        if st.peer_reset || self.flow.local.is_none() {
            return;
        }
        if final_size > st.fc.recv_highest {
            self.flow.recv_highest += final_size - st.fc.recv_highest;
            st.fc.recv_highest = final_size;
        }
        self.flow_release_unread(sid);
    }

    /// MAX_DATA / MAX_STREAM_DATA from the peer.
    pub(super) fn flow_on_credit(&mut self, f: &Frame) {
        match f {
            Frame::MaxData(v) => self.flow.send_max = self.flow.send_max.max(*v),
            Frame::MaxStreamData {
                stream_id,
                max_data,
            } => {
                if let Some(st) = self.streams.get_mut(&stream_id.0) {
                    st.fc.send_max = st.fc.send_max.max(*max_data);
                }
            }
            _ => {}
        }
    }

    /// How many more bytes `stream` accepts before its send
    /// buffer (queued plus unacknowledged) reaches the cap set
    /// by [`set_stream_send_buffer`](Self::set_stream_send_buffer).
    /// [`write_stream`](Self::write_stream) itself never
    /// refuses bytes; callers that want backpressure stop
    /// writing at zero. When the peer stops reading, its
    /// credit runs out, nothing more leaves, and this reaches
    /// zero.
    pub fn stream_send_capacity(&self, stream: StreamId) -> usize {
        let held = self
            .streams
            .get(&stream.0)
            .map_or(0, |st| st.pending_send.len() - st.acked_cursor);
        self.flow.send_buffer.saturating_sub(held)
    }

    /// Set the per-stream send-buffer cap used by
    /// [`stream_send_capacity`](Self::stream_send_capacity)
    /// (default [`DEFAULT_STREAM_SEND_BUFFER`]).
    pub fn set_stream_send_buffer(&mut self, bytes: usize) {
        self.flow.send_buffer = bytes;
    }

    /// Credit we still hold from the peer on `stream`
    /// (`None` for an unknown stream or while the peer's
    /// parameters are unknown;
    /// `u64::MAX` when the peer does no flow control).
    pub fn stream_send_credit(&mut self, stream: StreamId) -> Option<u64> {
        self.resolve_peer_params();
        if matches!(self.flow.peer, PeerParams::Unknown) {
            return None;
        }
        let side = self.side;
        let st = self.streams.get_mut(&stream.0)?;
        st.fc.init(stream.0, side, &self.flow);
        Some(st.fc.send_room(st.sent_offset).min(self.flow.send_room()))
    }
}

/// Limit on implicitly opened peer stream ids remembered at
/// once (a peer jumping further ahead is a protocol error).
const MAX_STREAM_GAPS: usize = 1024;

/// Which peer-initiated stream ids exist or have existed, so
/// late or duplicate data for a stream already reaped is
/// dropped instead of re-creating it (which would announce
/// it again and charge its bytes to the connection window
/// with nobody left to read them).
#[derive(Default)]
pub(crate) struct PeerStreamIds {
    /// Next unseen id per type (index 0 = bidi, 1 = uni),
    /// stored as `id + 4` so 0 means none seen.
    next: [u64; 2],
    /// Ids below `next` not seen yet (RFC 9000 §3.2: opening
    /// a stream implicitly opens every lower one of its type).
    gaps: alloc::collections::BTreeSet<u64>,
}

impl PeerStreamIds {
    /// `Ok(true)` = a new stream; `Ok(false)` = an id already
    /// opened and since reaped.
    pub(crate) fn admit(&mut self, sid: u64) -> Result<bool, Error> {
        let kind = ((sid >> 1) & 1) as usize;
        let lowest = sid & 3;
        let next = if self.next[kind] == 0 {
            lowest
        } else {
            self.next[kind] - 4
        };
        if sid < next {
            return Ok(self.gaps.remove(&sid));
        }
        let mut gap = next;
        while gap < sid {
            if self.gaps.len() >= MAX_STREAM_GAPS {
                return Err(Error::BadFrame);
            }
            self.gaps.insert(gap);
            gap += 4;
        }
        self.next[kind] = sid + 8;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grpcx_crypto::TlsConfig;

    fn client(tp: &TransportParams) -> Connection {
        Connection::new_client(&TlsConfig::client(), "flow.example", tp.encode()).expect("client")
    }

    #[test]
    fn data_past_the_granted_credit_is_a_flow_control_error() {
        let mut c = client(&TransportParams::with_windows(1000, 1500));
        // server-initiated bidi stream 1 uses bidi_remote credit
        assert_eq!(c.flow_on_recv(1, 1000), Ok(()));
        assert_eq!(c.flow_on_recv(1, 1001), Err(Error::FlowControl));
        // the connection window is shared: 1000 + 600 > 1500
        assert_eq!(c.flow_on_recv(5, 500), Ok(()));
        assert_eq!(c.flow_on_recv(5, 600), Err(Error::FlowControl));
    }

    #[test]
    fn opaque_local_parameters_enforce_nothing() {
        let mut c = Connection::new_client(&TlsConfig::client(), "flow.example", b"c".to_vec())
            .expect("client");
        assert_eq!(c.flow_on_recv(1, 1 << 40), Ok(()));
    }

    #[test]
    fn peer_stream_ids_drop_reaped_ids_and_keep_implicit_ones() {
        let mut ids = PeerStreamIds::default();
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
        assert_eq!(ids.admit(4 * 5000), Err(Error::BadFrame));
    }
}
