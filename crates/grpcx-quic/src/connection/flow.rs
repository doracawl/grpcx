//! Stream and connection flow control (RFC 9000 §4).
//!
//! Credit comes from the transport parameters each side
//! passed at construction. Local parameters that do not
//! decode as RFC 9000 transport parameters (legacy opaque
//! bytes) switch flow control off both ways, the
//! pre-flow-control behaviour; such an endpoint also accepts
//! a peer with opaque parameters. An endpoint that announces
//! real parameters fails the handshake on undecodable peer
//! parameters (TRANSPORT_PARAMETER_ERROR).
//!
//! Receive credit is re-granted only for bytes the
//! application has read, in steps of half a window, so an
//! application that stops reading stops the peer within one
//! window and the receive buffers stay bounded.

use super::Connection;
use super::send_streams::recount;
use super::stream_ids::is_local;
use crate::frame::Frame;
use crate::initial::Side;
use crate::transport_params::TransportParams;
use crate::varint::MAX_VARINT;
use crate::{Error, StreamId};
use alloc::collections::BTreeMap;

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
    /// Reclaimed streams whose final size is still unknown,
    /// kept so the peer's late bytes return their credit. A
    /// peer stream's count is re-granted only once its final
    /// size is known, and our new streams wait while too many
    /// of ours we closed lack it, so the map stays within the
    /// stream limits plus our own live streams and needs no
    /// eviction.
    pub(crate) reclaimed: BTreeMap<u64, Reclaimed>,
    /// Entries of `reclaimed` for streams we opened on the
    /// wire (those with `capped`).
    pub(crate) reclaimed_ours: u64,
    /// Our bidirectional streams with an entry, open on the
    /// wire and closed by us, still without the peer's final
    /// size.
    pub(crate) closed_unfinal_ours: u64,
    /// One past the highest bidirectional id of ours named on
    /// the wire (0 before any): the peer may use every lower
    /// id of ours (RFC 9000 §3.2).
    pub(crate) opened_bi_end: u64,
}

/// What is kept of a reclaimed stream until its final size.
#[derive(Clone, Copy)]
pub(crate) struct Reclaimed {
    /// Bytes counted against the connection window so far.
    pub(crate) counted: u64,
    /// The stream's receive limit.
    pub(crate) limit: u64,
    /// One of ours that counts toward the bound on new
    /// streams; not one the peer only knows implicitly.
    pub(crate) capped: bool,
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
            reclaimed: BTreeMap::new(),
            reclaimed_ours: 0,
            closed_unfinal_ours: 0,
            opened_bi_end: 0,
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

    /// Out-of-order segments the stream may hold: one per
    /// KiB of window, at least 64 (a full window of
    /// reordered 1350-byte packets needs fewer).
    pub(crate) fn max_parked(&self) -> usize {
        usize::try_from(self.recv_window / 1024)
            .unwrap_or(usize::MAX)
            .max(64)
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
    pub(super) fn resolve_peer_params(&mut self) -> Result<(), Error> {
        if !matches!(self.flow.peer, PeerParams::Unknown) {
            return Ok(());
        }
        let Some(raw) = self.endpoint.peer_transport_params() else {
            return Ok(());
        };
        self.flow.peer = match TransportParams::decode(&raw) {
            Ok(p) => {
                self.flow.send_max = self.flow.send_max.max(p.initial_max_data);
                self.stream_ids.set_peer(Some(p));
                PeerParams::Known(p)
            }
            Err(_) if self.flow.local.is_none() => {
                self.stream_ids.set_peer(None);
                PeerParams::Unlimited
            }
            Err(_) => return Err(Error::TransportParameter),
        };
        self.note_streams_blocked();
        Ok(())
    }

    /// Admit received stream bytes ending at `end` (`fin`:
    /// `end` is the final size): a peer that overruns the
    /// credit we granted is a FLOW_CONTROL_ERROR (RFC 9000
    /// §4.1), one that moves a final size a FINAL_SIZE_ERROR
    /// (§4.5).
    pub(super) fn flow_on_recv(&mut self, sid: u64, end: u64, fin: bool) -> Result<(), Error> {
        if end > MAX_VARINT {
            return Err(Error::FlowControl);
        }
        let side = self.side;
        if is_local(side, sid) {
            self.mark_open(sid);
        }
        let st = self.streams.entry(sid).or_default();
        st.opened = true;
        st.fc.init(sid, side, &self.flow);
        check_final_size(st.fin_offset, st.fc.recv_highest, end, fin)?;
        if fin {
            st.fin_offset = Some(end);
            recount(side, sid, st, &mut self.flow.closed_unfinal_ours);
        }
        if end <= st.fc.recv_highest {
            return Ok(());
        }
        if self.flow.local.is_some() && end > st.fc.recv_max {
            return Err(Error::FlowControl);
        }
        let grew = end - st.fc.recv_highest;
        st.fc.recv_highest = end;
        self.flow_count_received(grew)
    }

    /// Charge `n` newly received bytes to the connection.
    pub(super) fn flow_count_received(&mut self, n: u64) -> Result<(), Error> {
        self.flow.recv_highest = self.flow.recv_highest.saturating_add(n);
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

    pub(super) fn flow_conn_consumed(&mut self, n: u64, window: u64) {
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

    /// MAX_DATA / MAX_STREAM_DATA from the peer.
    pub(super) fn flow_on_credit(&mut self, f: &Frame) -> Result<(), Error> {
        match f {
            Frame::MaxData(v) => self.flow.send_max = self.flow.send_max.max(*v),
            Frame::MaxStreamData {
                stream_id,
                max_data,
            } => {
                self.check_send_side_frame(stream_id.0)?;
                if let Some(st) = self.streams.get_mut(&stream_id.0) {
                    st.fc.send_max = st.fc.send_max.max(*max_data);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// How many more bytes `stream` accepts before its send
    /// buffer (queued plus unacknowledged) reaches the cap set
    /// by [`set_stream_send_buffer`](Self::set_stream_send_buffer).
    /// [`write_stream`](Self::write_stream) itself never
    /// refuses bytes; callers that want backpressure stop
    /// writing at zero. When the peer stops reading, its
    /// credit runs out, nothing more leaves, and this reaches
    /// zero. It is also zero while the stream is held back
    /// ([`stream_blocked`](Self::stream_blocked)).
    pub fn stream_send_capacity(&self, stream: StreamId) -> usize {
        if self.stream_blocked(stream).is_some() {
            return 0;
        }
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
        if matches!(self.flow.peer, PeerParams::Unknown) {
            return None;
        }
        let side = self.side;
        let st = self.streams.get_mut(&stream.0)?;
        st.fc.init(stream.0, side, &self.flow);
        Some(st.fc.send_room(st.sent_offset).min(self.flow.send_room()))
    }
}

/// RFC 9000 §4.5: bytes ending at `end` against a stream
/// whose final size is `known`, or whose highest received
/// offset is `highest`.
pub(super) fn check_final_size(
    known: Option<u64>,
    highest: u64,
    end: u64,
    fin: bool,
) -> Result<(), Error> {
    let bad = match known {
        Some(f) => end > f || (fin && end != f),
        None => fin && end < highest,
    };
    if bad {
        return Err(Error::FinalSize);
    }
    Ok(())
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
        assert_eq!(c.flow_on_recv(1, 1000, false), Ok(()));
        assert_eq!(c.flow_on_recv(1, 1001, false), Err(Error::FlowControl));
        // the connection window is shared: 1000 + 600 > 1500
        assert_eq!(c.flow_on_recv(5, 500, false), Ok(()));
        assert_eq!(c.flow_on_recv(5, 600, false), Err(Error::FlowControl));
    }

    #[test]
    fn opaque_local_parameters_enforce_nothing() {
        let mut c = Connection::new_client(&TlsConfig::client(), "flow.example", b"c".to_vec())
            .expect("client");
        assert_eq!(c.flow_on_recv(1, 1 << 40, false), Ok(()));
    }
}
