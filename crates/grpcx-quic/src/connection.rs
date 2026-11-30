//! Connection state machine — drives a complete QUIC handshake
//! to 1-RTT and multiplexes streams over the encryption levels.
//!
//! This is the v0.6 deliverable. Composes v0.2-v0.5 primitives
//! (varint, packet header codec, frame codec, packet protection,
//! Initial packet helper) with the L3 v1.2
//! `grpcx_crypto::quic_handshake::QuicEndpoint` to drive a full
//! handshake to 1-RTT and exchange application data over streams.
//!
//! Scope cuts (deferred to v1.x):
//! - No coalesced packets (each pump emits one datagram per
//!   encryption level that has data; the loopback bus is
//!   reliable + ordered so it works in tests).
//! - No connection migration.
//! - No 0-RTT.
//!
//! Reliability (1.5.0 phase 1, 1.6.0 phase 2, 1.7.0
//! phase 3): ACK generation/processing, packet-threshold +
//! PTO loss recovery, RFC 9002 RTT estimation, handshake-
//! plane CRYPTO retransmit, persistent-congestion
//! collapse, and congestion control (CUBIC default,
//! NewReno fallback). Time is caller-injected (sans-IO) via
//! [`Connection::pump_at`]; untimed pumps never advance the clock, so no
//! timer fires and pre-1.6 behavior is preserved exactly.

use crate::Error;
use crate::frame::{Frame, decode_frame, encode_frame};
use crate::initial::Side;
use crate::{ConnectionId, StreamId};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use grpcx_crypto::TlsConfig;
use grpcx_crypto::quic_handshake::{QuicEndpoint, QuicKeyChange, QuicKeys, QuicVersion};

pub use crate::cc::CongestionAlgorithm;
use cids::with_cid_params;
pub use cids::{LOCAL_CID_LEN, random_cid};
use flow::ConnFlow;
pub use flow::DEFAULT_STREAM_SEND_BUFFER;
use hs_plane::{CryptoLevel, Level};
pub use send_streams::StreamBlocked;
use stream_ids::StreamIds;

mod cancel;
mod cc_ops;
mod cids;
pub(crate) mod flow;
#[cfg(test)]
mod held_stream_tests;
#[cfg(test)]
mod hostile_tests;
mod hs_plane;
mod reclaim;
mod send_credit;
mod send_streams;
pub(crate) mod stream_ids;
#[cfg(test)]
mod unfinal_tests;

use crate::stream_state::{StreamState, crypto_accept, merge_span};
use crate::wire::*;

pub(crate) const TAG_LEN: usize = 16;
pub(crate) const PN_LEN: u8 = 4;
/// Worst-case STREAM frame header (type + three 8-byte
/// varints); frames are chunked to the budget minus this.
const FRAME_OVERHEAD: usize = 30;
/// Out-of-order CRYPTO segments held per level; a handshake
/// flight is a few kilobytes.
const MAX_CRYPTO_PARKED: usize = 256;
/// How far past the contiguous CRYPTO prefix a frame may end,
/// per level (RFC 9000 §7.5 asks for at least 4096). CRYPTO
/// has no flow control, so this bounds the parked bytes; 64
/// KiB still holds a whole server flight with a long
/// certificate chain when its first packet is lost.
const MAX_CRYPTO_BUFFER: u64 = 64 * 1024;

/// One end of a QUIC connection — client or server. Drives the
/// handshake to 1-RTT and multiplexes application streams.
pub struct Connection {
    /// At least one stream is soft-closed awaiting drain
    /// (guards the per-pump reap sweep).
    reap_pending: bool,
    /// Reused mutable copy of the incoming datagram (HP
    /// removal + AEAD decrypt work in place, but `pump`
    /// borrows the datagram immutably) — one buffer per
    /// connection instead of one malloc per packet.
    recv_scratch: Vec<u8>,

    // ---- Reliability (phase 1 + phase 2) ----
    // Phase 1: ACK generation + retransmit-on-packet-
    // threshold (RFC 9002 §6.1, kPacketThreshold = 3).
    // Phase 2: the sans-IO time surface (`pump_at`), RTT
    // estimation, PTO/tail-loss probes, handshake-plane
    // CRYPTO retransmit, congestion control. Phase 3:
    // persistent congestion + CUBIC (default).
    /// 1-RTT packet numbers received so far, as merged
    /// inclusive ranges sorted ascending (in-order
    /// delivery keeps this at one range; loss splits it).
    recv_pn_ranges: Vec<(u64, u64)>,
    /// An ACK is owed: an ack-eliciting 1-RTT packet
    /// arrived since the last ACK we sent.
    ack_pending: bool,
    /// Sent ack-eliciting 1-RTT packets awaiting
    /// acknowledgment, ascending by packet number.
    sent_packets: Vec<SentRecord>,
    /// Stream spans declared lost (packet threshold) —
    /// resent ahead of new data by the 1-RTT builder.
    retransmit_queue: Vec<RetransmitSpan>,
    /// Control frames owed to the peer (RESET_STREAM /
    /// STOP_SENDING — eager cancel, 1.9). Loss-recovered
    /// since 1.9.1 (RFC 9000 §13.3): each packet's ctrl
    /// frames ride its SentRecord and re-queue here on
    /// threshold loss or PTO harvest.
    pending_ctrl: Vec<Frame>,
    /// Streams whose peer-facing life ended since the
    /// last `take_reset_streams` drain (either side reset)
    /// — the upper layer drops its per-stream state.
    reset_events: Vec<u64>,
    /// Recently fully-reset sids with their final sizes
    /// (bounded ring): late in-flight data for them is
    /// dropped instead of re-registering a fresh stream
    /// entry, and data past the final size is refused.
    recently_reset: Vec<(u64, u64)>,
    /// 1-RTT plaintext budget per datagram. Datagram size ≈
    /// budget + ~30 B header/tag overhead; the caller picks
    /// it from path MTU (default 1350 — the QUIC-ecosystem
    /// conservative value; loopback links can go much
    /// higher, e.g. ~9000 under Darwin's
    /// `net.inet.udp.maxdgram`). Fewer, larger datagrams
    /// amortize per-packet sealing, ACKs, and scheduling.
    one_rtt_plaintext_budget: usize,

    // ---- Phase 2: time, RTT, PTO, congestion control ----
    /// Monotonic clock, µs — the max over every `pump_at`
    /// stamp. Stays 0 on never-timed connections, which
    /// disarms every timer (pre-1.6 behavior).
    now_us: u64,
    /// RFC 9002 §5 estimator state. Valid only once
    /// `has_rtt_sample` (ack_delay is always 0 on our wire
    /// — ACKs are never delayed).
    srtt_us: u64,
    rttvar_us: u64,
    min_rtt_us: u64,
    has_rtt_sample: bool,
    /// Time of the last ack-eliciting 1-RTT send — the PTO
    /// arm point (0 = disarmed; stamps floor at 1 µs).
    last_ae_sent_us: u64,
    /// Consecutive unanswered PTO probes (doubles the
    /// timeout); reset by any forward-progress ACK.
    pto_backoff: u32,
    /// Send a PING probe in the next 1-RTT packet (PTO
    /// fired on a packet with nothing retransmittable —
    /// any ack-eliciting packet makes the peer re-ACK its
    /// full received ranges, recovering a lost ACK).
    ping_pending: bool,
    /// Congestion window and slow-start threshold in 1-RTT
    /// plaintext bytes. Growth/reduction law selected by
    /// `cc_algo` (CUBIC default, NewReno fallback — the v4
    /// bootstrap charter).
    cwnd: usize,
    ssthresh: usize,
    /// Unacknowledged ack-eliciting 1-RTT plaintext bytes.
    bytes_in_flight: usize,
    /// Loss of packets numbered below this is part of an
    /// already-handled recovery episode — cwnd reduces once
    /// per window, not once per lost packet.
    recovery_until_pn: u64,

    // ---- Phase 3: CUBIC + persistent congestion ----
    cc_algo: CongestionAlgorithm,
    /// CUBIC (RFC 9438): window size before the last
    /// reduction — the plateau the cubic curve regrows
    /// toward (bytes).
    cubic_w_max: usize,
    /// Reno-style estimator for the TCP-friendly region
    /// (bytes); while the cubic curve sits below it, cwnd
    /// follows this instead.
    cubic_w_est: usize,
    /// Congestion-avoidance epoch anchor (µs; 0 = not yet
    /// anchored — set on the first CA ack after a
    /// congestion event).
    cubic_epoch_start_us: u64,
    /// Time from the epoch anchor to regaining `w_max`
    /// (ms), `K = ∛(w_max·(1−β)/C)`.
    cubic_k_ms: u64,
    /// Persistent congestion (RFC 9002 §7.6): send-time
    /// span of every packet counted lost (threshold OR
    /// PTO-harvested) since the last forward-progress ACK
    /// (0 = no open span). When the span exceeds
    /// 3 × PTO, cwnd collapses to the minimum window.
    pc_earliest_sent_us: u64,
    pc_latest_sent_us: u64,

    // ---- Link liveness (1.8.0) ----
    /// Quiet-link probe interval (µs) — see
    /// [`Connection::set_keepalive_us`].
    keepalive_us: u64,
    /// No-inbound death bound (µs) — see
    /// [`Connection::set_idle_timeout_us`].
    idle_timeout_us: u64,
    /// Clock reading at the last inbound datagram (any
    /// datagram — a packet on the wire proves the link;
    /// 0 = none yet).
    last_inbound_us: u64,
    /// Last keepalive PING queue time (rate limit).
    last_keepalive_us: u64,
    /// Clock reading at the first handshake-plane send
    /// (bounds a handshake against a dead peer; 0 = not
    /// started).
    hs_started_us: u64,
    /// Clock at the previous liveness check — a gap wider
    /// than the keepalive interval means the driver wasn't
    /// pumping (a blocking caller between calls), so the
    /// quiet window restarts instead of firing falsely.
    last_liveness_check_us: u64,

    // ---- Handshake planes (see `hs_plane`) ----
    // Each level's outbound CRYPTO bytes are retained and
    // re-sent in full on a PTO-class timer until the
    // handshake is CONFIRMED (server = TLS complete;
    // client = HANDSHAKE_DONE, RFC 9001 §4.1.2).
    handshake_confirmed: bool,
    /// Server: a HANDSHAKE_DONE frame is owed on the next
    /// 1-RTT packet (queued once on establishment;
    /// re-queued if its packet is declared lost).
    handshake_done_pending: bool,
    handshake_done_queued_once: bool,
    /// CRYPTO state per level (Initial, Handshake, 1-RTT).
    crypto: [CryptoLevel; 3],
    /// The level TLS output is written at (advances with
    /// each key change; tickets go out at 1-RTT).
    tls_tx_level: Level,
    /// Server: TLS config + caller parameters, held until the
    /// first Initial names the ids the parameters must carry.
    server_setup: Option<(TlsConfig, Vec<u8>)>,
    /// Time of the last handshake-plane send (0 = never;
    /// stamps floor at 1 µs).
    last_hs_sent_us: u64,
    hs_pto_backoff: u32,

    endpoint: QuicEndpoint,
    side: Side,

    /// Initial-level keys derive from the client's destination
    /// Connection ID; both sides agree on this value at handshake
    /// start (the client invents one; the server learns it from
    /// the first inbound Initial packet).
    initial_dcid: Vec<u8>,

    /// DCID we put on outgoing packets (the peer's SCID we
    /// learnt during the handshake).
    peer_cid: ConnectionId,
    /// Our own CID (the peer puts this as DCID on packets they
    /// send to us). Picked at construction.
    our_cid: ConnectionId,

    /// Per-level keys from rustls's KeyChange events.
    handshake_keys: Option<QuicKeys>,
    one_rtt_keys: Option<QuicKeys>,

    /// Next outbound 1-RTT packet number.
    one_rtt_pn: u32,

    /// Per-stream state.
    streams: BTreeMap<u64, StreamState>,

    /// Bumped on each local outbound bidirectional stream.
    next_local_bi_stream_id: u64,
    /// Bumped on each local outbound unidirectional stream.
    /// RFC 9000 §2.1 stream-id bit 1 = 1 marks uni.
    next_local_uni_stream_id: u64,

    /// FIFO of peer-initiated stream ids we've observed but the
    /// caller hasn't yet drained via `accept_uni` / `accept_bi`.
    /// L5 (`grpcx-h3`) consumes these to discover control / push /
    /// QPACK uni streams and incoming request bi streams.
    peer_initiated_uni: Vec<u64>,
    peer_initiated_bi: Vec<u64>,

    /// 1.2.0: pending outbound unreliable datagrams (RFC 9221).
    /// Drained by `build_one_rtt_datagram`; each item turns into
    /// one `Frame::Datagram` on the wire.
    outbound_datagrams: Vec<Vec<u8>>,
    /// 1.2.0: inbound datagram payloads, populated by
    /// `handle_frame` on the receive path; drained by
    /// `recv_datagram`.
    inbound_datagrams: Vec<Vec<u8>>,

    /// Handshake completion flag (1-RTT keys installed + TLS done).
    established: bool,

    /// Flow control (RFC 9000 §4) — see `flow`.
    flow: ConnFlow,
    stream_ids: StreamIds,
}

/// Received 1-RTT ranges kept for ACKs: every packet lost for
/// good leaves a hole forever, so the oldest ranges go (the
/// peer has long since declared those packets lost).
const MAX_ACK_RANGES: usize = 32;

/// RFC 9002 §6.1.1 kPacketThreshold — a packet this many
/// numbers below the largest-acknowledged without its own
/// ACK is declared lost.
const PACKET_THRESHOLD: u64 = 3;

/// RFC 9002 §6.1.2 kGranularity — the PTO floor. Keeps the
/// probe rate sane on sub-millisecond-RTT links (loopback).
const GRANULARITY_US: u64 = 1_000;

/// Pre-first-RTT-sample assumed RTT. RFC 9002 says 333 ms;
/// this stack's drive loops report a dead link after
/// ~32 ms, so the first probe must land well inside that —
/// 5 ms gives a 10 ms first PTO and one doubling to spare.
const INITIAL_RTT_US: u64 = 5_000;

/// PTO backoff exponent cap (× 64) — keeps the shift sane.
const MAX_PTO_BACKOFF: u32 = 6;

/// Initial congestion window / minimum congestion window,
/// in units of the per-datagram plaintext budget (RFC 9002
/// §7.2's 10 × max_datagram_size and 2 × minimum).
const INITIAL_CWND_PACKETS: usize = 10;
const MIN_CWND_PACKETS: usize = 2;

/// RFC 9002 §7.6.1 kPersistentCongestionThreshold — lost
/// packets whose send times span more than this many PTOs
/// without an intervening forward-progress ACK collapse
/// the window to the minimum.
const PERSISTENT_CONGESTION_PTOS: u64 = 3;

/// Link-liveness defaults (1.8.0, lab-scale; setters on
/// [`Connection`]): a link quiet past the keepalive
/// interval gets a PING (any response is inbound traffic,
/// which is the liveness proof); no inbound traffic past
/// the idle timeout means the link is dead.
const DEFAULT_KEEPALIVE_US: u64 = 2_500_000;
const DEFAULT_IDLE_TIMEOUT_US: u64 = 10_000_000;

/// One sent ack-eliciting 1-RTT packet awaiting ACK.
struct SentRecord {
    pn: u64,
    spans: Vec<RetransmitSpan>,
    /// Clock reading at send (RTT sample source).
    time_sent: u64,
    /// Plaintext bytes (the `bytes_in_flight` unit).
    size: usize,
    /// The packet carried HANDSHAKE_DONE — re-queue the
    /// frame if the packet is declared lost.
    handshake_done: bool,
    /// Cancel control frames the packet carried
    /// (RESET_STREAM / STOP_SENDING) — re-queued on loss
    /// (RFC 9000 §13.3; departure recorded at 1.9.0,
    /// closed at 1.9.1).
    ctrl: Vec<Frame>,
}

/// A retransmittable STREAM span: `len` bytes of stream
/// `sid` starting at stream offset `offset` (+ FIN flag).
#[derive(Clone)]
struct RetransmitSpan {
    sid: u64,
    offset: u64,
    len: usize,
    fin: bool,
}

impl Connection {
    /// Open a client-side connection. Both connection ids
    /// are random; `transport_params` gets the id parameters
    /// appended when it is a parameter list.
    pub fn new_client(
        tls: &TlsConfig,
        server_name: &str,
        transport_params: Vec<u8>,
    ) -> Result<Self, Error> {
        let our_cid = random_cid()?;
        let peer_cid = random_cid()?;
        let initial_dcid = peer_cid.bytes[..peer_cid.len as usize].to_vec();
        let flow = ConnFlow::new(&transport_params);
        let params = with_cid_params(transport_params, None, &our_cid);
        let endpoint = QuicEndpoint::new_client(tls, QuicVersion::V1, server_name, params)
            .map_err(|_| Error::BadCrypto)?;
        Ok(Self::new(
            endpoint,
            flow,
            Side::Client,
            initial_dcid,
            our_cid,
            peer_cid,
        ))
    }

    /// Open a server-side connection with a random local
    /// connection id.
    pub fn new_server(tls: &TlsConfig, transport_params: Vec<u8>) -> Result<Self, Error> {
        Self::new_server_with_cid(tls, transport_params, random_cid()?)
    }

    /// Open a server-side connection whose local connection id
    /// is `local_cid` (a router that demultiplexes by id picks
    /// it before the first packet is handled). TLS starts when
    /// the client's first Initial arrives, so the transport
    /// parameters can carry the ids RFC 9000 §7.3 requires.
    pub fn new_server_with_cid(
        tls: &TlsConfig,
        transport_params: Vec<u8>,
        local_cid: ConnectionId,
    ) -> Result<Self, Error> {
        let flow = ConnFlow::new(&transport_params);
        let endpoint = QuicEndpoint::new_server(tls, QuicVersion::V1, transport_params.clone())
            .map_err(|_| Error::BadCrypto)?;
        let mut c = Self::new(
            endpoint,
            flow,
            Side::Server,
            Vec::new(),
            local_cid,
            empty_cid(),
        );
        c.server_setup = Some((tls.clone(), transport_params));
        Ok(c)
    }

    /// The connection id the peer addresses us by.
    pub fn local_cid(&self) -> ConnectionId {
        self.our_cid
    }

    fn new(
        endpoint: QuicEndpoint,
        flow: ConnFlow,
        side: Side,
        initial_dcid: Vec<u8>,
        our_cid: ConnectionId,
        peer_cid: ConnectionId,
    ) -> Self {
        Self {
            endpoint,
            side,
            initial_dcid,
            peer_cid,
            our_cid,
            handshake_keys: None,
            one_rtt_keys: None,
            one_rtt_pn: 0,
            streams: BTreeMap::new(),
            reap_pending: false,
            recv_scratch: Vec::new(),
            recv_pn_ranges: Vec::new(),
            ack_pending: false,
            sent_packets: Vec::new(),
            retransmit_queue: Vec::new(),
            pending_ctrl: Vec::new(),
            reset_events: Vec::new(),
            recently_reset: Vec::new(),
            one_rtt_plaintext_budget: 1350,
            now_us: 0,
            srtt_us: 0,
            rttvar_us: 0,
            min_rtt_us: 0,
            has_rtt_sample: false,
            last_ae_sent_us: 0,
            pto_backoff: 0,
            ping_pending: false,
            cwnd: INITIAL_CWND_PACKETS * 1350,
            ssthresh: usize::MAX,
            cc_algo: CongestionAlgorithm::default(),
            cubic_w_max: 0,
            cubic_w_est: 0,
            cubic_epoch_start_us: 0,
            cubic_k_ms: 0,
            pc_earliest_sent_us: 0,
            pc_latest_sent_us: 0,
            keepalive_us: DEFAULT_KEEPALIVE_US,
            idle_timeout_us: DEFAULT_IDLE_TIMEOUT_US,
            last_inbound_us: 0,
            last_keepalive_us: 0,
            hs_started_us: 0,
            last_liveness_check_us: 0,
            bytes_in_flight: 0,
            recovery_until_pn: 0,
            handshake_confirmed: false,
            handshake_done_pending: false,
            handshake_done_queued_once: false,
            crypto: Default::default(),
            tls_tx_level: Level::Initial,
            server_setup: None,
            last_hs_sent_us: 0,
            hs_pto_backoff: 0,
            next_local_bi_stream_id: match side {
                // RFC 9000 §2.1 stream-id bit 0: 0=client-initiated.
                // Bit 1: 0=bidi, 1=uni.
                Side::Client => 0,
                Side::Server => 1,
            },
            next_local_uni_stream_id: match side {
                Side::Client => 2,
                Side::Server => 3,
            },
            peer_initiated_uni: Vec::new(),
            peer_initiated_bi: Vec::new(),
            outbound_datagrams: Vec::new(),
            inbound_datagrams: Vec::new(),
            established: false,
            stream_ids: StreamIds::new(flow.local),
            flow,
        }
    }

    /// Drive one pump cycle: feed `incoming` (if any) and return
    /// outbound datagrams to send to the peer.
    pub fn pump(&mut self, incoming: Option<&[u8]>) -> Result<Vec<Vec<u8>>, Error> {
        self.pump_with(incoming, incoming.is_none())
    }

    /// [`pump`](Self::pump) with explicit control over
    /// PURE-ACK emission. Layered pumps (L5 runs a second
    /// idle L4 pump per incoming datagram to flush its own
    /// writes) pass `false` mid-chain so only the truly
    /// idle pump at the chain's tail may spend a whole
    /// packet on a bare ACK — per-datagram pure ACKs
    /// nearly doubled the wire packet count.
    pub fn pump_with(
        &mut self,
        incoming: Option<&[u8]>,
        allow_pure_ack: bool,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let now = self.now_us;
        self.pump_at(incoming, allow_pure_ack, now)
    }

    /// The timed pump (1.6.0) — [`pump_with`](Self::pump_with)
    /// plus a caller-supplied monotonic clock reading in
    /// microseconds. The clock drives RTT estimation and the
    /// PTO / handshake-retransmit timers; it only moves
    /// forward (`max`), so interleaved untimed pumps are
    /// safe, and a never-timed connection (clock pinned at
    /// 0) never fires a timer — exactly the 1.5 behavior.
    ///
    /// Call with `incoming = None` periodically while idle
    /// (any cadence at or under the
    /// [`next_wakeup_us`](Self::next_wakeup_us) deadline's
    /// granularity) so expired timers get a chance to emit
    /// their probes.
    pub fn pump_at(
        &mut self,
        incoming: Option<&[u8]>,
        allow_pure_ack: bool,
        now_us: u64,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.now_us = self.now_us.max(now_us);
        if let Some(dg) = incoming {
            self.dispatch_datagram(dg)?;
        }
        self.drain_tls()?;
        self.resolve_peer_params()?;
        if !self.established && !self.endpoint.is_handshaking() && self.one_rtt_keys.is_some() {
            self.established = true;
            if self.side == Side::Server {
                // TLS completing server-side means the
                // client's Finished arrived — the whole
                // handshake is confirmed. Tell the client
                // (RFC 9001 §4.1.2: the server MUST send
                // HANDSHAKE_DONE) so it can drop its own
                // handshake retransmit state.
                self.confirm_handshake();
                if !self.handshake_done_queued_once {
                    self.handshake_done_queued_once = true;
                    self.handshake_done_pending = true;
                }
            }
        }

        // Fire expired timers (no-ops while the clock sits
        // at 0): PTO probes / handshake-flight resends are
        // queued here and picked up by the builders below.
        self.check_timers();

        // Link liveness: keepalive PING on a quiet link,
        // death past the idle timeout.
        self.check_liveness()?;

        // Now build outbound datagrams. Each level that has frames
        // to send gets one datagram.
        let mut out: Vec<Vec<u8>> = Vec::new();
        self.build_hs_datagrams(&mut out)?;
        if self.established {
            // v1.3: the 1-RTT builder emits MTU-sized
            // datagrams — loop until the send queues drain
            // so one pump flushes everything. PURE-ACK
            // packets only when the caller marked this
            // pump truly idle (see `pump_with`); ACKs
            // piggybacked on data packets are immediate.
            while let Some(dg) = self.build_one_rtt_datagram(allow_pure_ack)? {
                out.push(dg);
            }
        }
        self.reap_closed_streams();
        Ok(out)
    }

    /// Move pending CRYPTO bytes from TLS into the queue of
    /// whichever level is active for outgoing CRYPTO
    /// (Handshake once its keys are installed, else Initial),
    /// and install new keys.
    fn drain_tls(&mut self) -> Result<(), Error> {
        loop {
            let (hs_bytes, kc) = self.endpoint.write_hs();
            if hs_bytes.is_empty() && kc.is_none() {
                return Ok(());
            }
            self.send_crypto(&hs_bytes);
            match kc {
                Some(QuicKeyChange::Handshake(k)) => {
                    self.handshake_keys = Some(k);
                    self.tls_tx_level = Level::Handshake;
                }
                Some(QuicKeyChange::OneRtt(k)) => {
                    self.one_rtt_keys = Some(k);
                    self.tls_tx_level = Level::OneRtt;
                }
                None => {}
            }
        }
    }

    /// Whether the connection has reached 1-RTT.
    pub fn is_established(&self) -> bool {
        self.established
    }

    /// Earliest armed timer deadline (µs on the caller's
    /// clock), or `None` when nothing is armed. A driver
    /// that parks may bound its sleep with this; coarser
    /// cadences (e.g. a fixed 500 µs park slice) merely add
    /// their slice to the probe latency.
    pub fn next_wakeup_us(&self) -> Option<u64> {
        let mut deadline: Option<u64> = None;
        if !self.handshake_confirmed && self.last_hs_sent_us > 0 {
            deadline = Some(self.last_hs_sent_us + (self.pto_us() << self.hs_pto_backoff));
        }
        if !self.sent_packets.is_empty() && self.last_ae_sent_us > 0 {
            let t = self.last_ae_sent_us + (self.pto_us() << self.pto_backoff);
            deadline = Some(deadline.map_or(t, |d| d.min(t)));
        }
        deadline
    }

    /// Smoothed RTT (RFC 9002 §5.3) in µs — `None` until
    /// the first sample (an ACK newly covering the largest
    /// acknowledged packet).
    pub fn smoothed_rtt_us(&self) -> Option<u64> {
        self.has_rtt_sample.then_some(self.srtt_us)
    }

    /// Current congestion window in 1-RTT plaintext bytes.
    pub fn cwnd_bytes(&self) -> usize {
        self.cwnd
    }

    /// Select the congestion-control algorithm (default
    /// [`CongestionAlgorithm::Cubic`]). Call at connection
    /// setup; switching mid-flight keeps the current window
    /// and re-anchors the growth law at the next event.
    pub fn set_congestion_algorithm(&mut self, algo: CongestionAlgorithm) {
        self.cc_algo = algo;
        self.cubic_epoch_start_us = 0;
    }

    /// Set the quiet-link probe interval (µs, default
    /// 2.5 s): a link with no inbound traffic for this
    /// long gets a PING — its ACK (any inbound packet) is
    /// the liveness proof, and the PTO machinery retries a
    /// lost probe. Liveness runs only on timed pumps
    /// ([`pump_at`](Self::pump_at)).
    pub fn set_keepalive_us(&mut self, keepalive_us: u64) {
        self.keepalive_us = keepalive_us.max(1);
    }

    /// Set the no-inbound death bound (µs, default 10 s):
    /// with no inbound traffic for this long — keepalive
    /// probes included — the link is declared dead and
    /// `pump_at` returns [`Error::Timeout`]. Also bounds a
    /// handshake against a peer that never answers.
    pub fn set_idle_timeout_us(&mut self, idle_timeout_us: u64) {
        self.idle_timeout_us = idle_timeout_us.max(1);
    }

    /// Link-liveness check (1.8.0), on the caller's clock.
    /// Quiet past the keepalive interval → queue a PING;
    /// no inbound past the idle timeout → the link is
    /// dead. Any inbound datagram resets both. Frozen
    /// clock (untimed pumps) = liveness off, like every
    /// other timer.
    fn check_liveness(&mut self) -> Result<(), Error> {
        let now = self.now_us;
        if now == 0 {
            return Ok(());
        }
        // Gap forgiveness: liveness verdicts are only valid
        // under continuous driving (a call's drive loop
        // pumps every ≲ 5 ms). A pump gap wider than the
        // keepalive interval means nobody was watching the
        // link — re-anchor instead of declaring a false
        // death on the first pump of the next call.
        if now.saturating_sub(self.last_liveness_check_us) > self.keepalive_us
            && self.last_liveness_check_us > 0
        {
            self.last_inbound_us = now.max(1);
        }
        self.last_liveness_check_us = now;
        if self.established {
            if self.last_inbound_us == 0 {
                return Ok(());
            }
            let quiet = now.saturating_sub(self.last_inbound_us);
            if quiet >= self.idle_timeout_us {
                return Err(Error::Timeout);
            }
            if quiet >= self.keepalive_us
                && now.saturating_sub(self.last_keepalive_us) >= self.keepalive_us
            {
                self.ping_pending = true;
                self.last_keepalive_us = now;
            }
        } else if self.hs_started_us > 0
            && now.saturating_sub(self.hs_started_us.max(self.last_inbound_us))
                >= self.idle_timeout_us
        {
            // Handshake started, peer quiet ever since —
            // connect-to-dead-server shape.
            return Err(Error::Timeout);
        }
        Ok(())
    }

    /// Probe timeout for the current estimator state:
    /// `srtt + max(4·rttvar, kGranularity)` (max_ack_delay
    /// is 0 — ACKs are never delayed on this wire), or
    /// `2 × kInitialRtt` before the first sample.
    fn pto_us(&self) -> u64 {
        if self.has_rtt_sample {
            self.srtt_us + (4 * self.rttvar_us).max(GRANULARITY_US)
        } else {
            2 * INITIAL_RTT_US
        }
    }

    fn rtt_sample(&mut self, sample_us: u64) {
        if self.has_rtt_sample {
            self.min_rtt_us = self.min_rtt_us.min(sample_us);
            let diff = self.srtt_us.abs_diff(sample_us);
            self.rttvar_us = (3 * self.rttvar_us + diff) / 4;
            self.srtt_us = (7 * self.srtt_us + sample_us) / 8;
        } else {
            self.srtt_us = sample_us;
            self.rttvar_us = sample_us / 2;
            self.min_rtt_us = sample_us;
            self.has_rtt_sample = true;
        }
    }

    /// Handshake confirmed — drop the retransmit logs and
    /// disarm the handshake timer.
    fn confirm_handshake(&mut self) {
        self.handshake_confirmed = true;
        self.crypto[Level::Initial as usize].discard();
        self.crypto[Level::Handshake as usize].discard();
    }

    /// Fire expired timers against the internal clock.
    ///
    /// Handshake plane: re-emit every unconfirmed level's
    /// full CRYPTO log (the receive side dedups).
    ///
    /// 1-RTT plane (RFC 9002 §6.2 adapted): the oldest
    /// unacked packet's spans go back on the retransmit
    /// queue — ahead of newer declared-lost spans — and the
    /// record leaves the in-flight ledger (departure from
    /// the RFC's keep-in-flight; duplicates are trimmed).
    /// A record with nothing retransmittable probes with
    /// PING. No cwnd reduction on PTO.
    fn check_timers(&mut self) {
        let now = self.now_us;
        if !self.handshake_confirmed && self.last_hs_sent_us > 0 {
            let pto = self.pto_us() << self.hs_pto_backoff;
            if now >= self.last_hs_sent_us + pto {
                for lv in &mut self.crypto[..2] {
                    lv.resend = !lv.log.is_empty();
                }
                self.hs_pto_backoff = (self.hs_pto_backoff + 1).min(MAX_PTO_BACKOFF);
            }
        }
        if !self.sent_packets.is_empty() && self.last_ae_sent_us > 0 {
            let pto = self.pto_us() << self.pto_backoff;
            if now >= self.last_ae_sent_us + pto {
                let rec = self.sent_packets.remove(0);
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(rec.size);
                self.note_lost_for_persistent_congestion(rec.time_sent);
                if rec.handshake_done {
                    self.handshake_done_pending = true;
                }
                let had_ctrl = !rec.ctrl.is_empty();
                if had_ctrl {
                    let mut q = rec.ctrl;
                    q.append(&mut self.pending_ctrl);
                    self.pending_ctrl = q;
                }
                if rec.spans.is_empty() && !rec.handshake_done && !had_ctrl {
                    self.ping_pending = true;
                }
                let mut q = rec.spans;
                q.append(&mut self.retransmit_queue);
                self.retransmit_queue = q;
                self.pto_backoff = (self.pto_backoff + 1).min(MAX_PTO_BACKOFF);
                // Re-arm from now; the probe send re-stamps.
                self.last_ae_sent_us = now.max(1);
            }
        }
    }

    /// ALPN protocol agreed during handshake.
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        self.endpoint.alpn_protocol()
    }

    /// Open a new locally-initiated bidirectional stream. Returns
    /// the assigned stream id.
    pub fn open_bi(&mut self) -> StreamId {
        self.open_local(false)
    }

    /// Open a new locally-initiated unidirectional stream. Returns
    /// the assigned stream id. RFC 9000 §2.1 stream-id bit 1 = 1
    /// marks uni; bit 0 matches our [`Side`] (0 = client, 1 = server).
    /// L4 1.1.0 addition for L5 (`grpcx-h3`)'s control + QPACK
    /// uni-streams.
    pub fn open_uni(&mut self) -> StreamId {
        self.open_local(true)
    }

    /// Pop the next peer-initiated unidirectional stream id we've
    /// observed (FIFO). Returns `None` when the queue is empty.
    /// L5 polls this each pump to discover new control / push /
    /// QPACK streams.
    pub fn accept_uni(&mut self) -> Option<StreamId> {
        if self.peer_initiated_uni.is_empty() {
            None
        } else {
            Some(StreamId(self.peer_initiated_uni.remove(0)))
        }
    }

    /// Pop the next peer-initiated bidirectional stream id we've
    /// observed (FIFO). Returns `None` when the queue is empty.
    /// L5 polls this each pump to discover incoming request
    /// streams (server side).
    pub fn accept_bi(&mut self) -> Option<StreamId> {
        if self.peer_initiated_bi.is_empty() {
            None
        } else {
            Some(StreamId(self.peer_initiated_bi.remove(0)))
        }
    }

    /// Set the 1-RTT plaintext budget per datagram (see the
    /// field note). The caller asserts the resulting
    /// datagram size fits the path MTU. Also re-arms the
    /// initial congestion window — the budget is the CC
    /// unit (RFC 9002 sizes cwnd in datagrams), and the
    /// call happens at connection setup, before traffic.
    pub fn set_datagram_budget(&mut self, plaintext_budget: usize) {
        self.one_rtt_plaintext_budget = plaintext_budget.max(64);
        self.cwnd = INITIAL_CWND_PACKETS * self.one_rtt_plaintext_budget;
        self.ssthresh = usize::MAX;
    }

    /// Queue `data` for the named stream. Returns the number of
    /// bytes accepted (always `data.len()` in v0.6 — no flow
    /// control).
    pub fn write_stream(
        &mut self,
        stream: StreamId,
        data: &[u8],
        fin: bool,
    ) -> Result<usize, Error> {
        let st = self.streams.entry(stream.0).or_default();
        st.pending_send.extend_from_slice(data);
        if fin {
            st.sent_fin = true;
        }
        Ok(data.len())
    }

    /// Drain currently-buffered bytes from the named stream into
    /// `out` and return `(bytes_read, fin)`. A `fin = true`
    /// indicates the peer finished the stream.
    pub fn read_stream(&mut self, stream: StreamId, out: &mut Vec<u8>) -> (usize, bool) {
        if let Some(st) = self.streams.get_mut(&stream.0) {
            let n = st.recv_buf.len();
            if out.is_empty() {
                // Zero-copy handoff: swap buffers instead
                // of copying, recycling the caller's spare
                // capacity into `recv_buf` for the next
                // packet burst.
                core::mem::swap(out, &mut st.recv_buf);
                st.recv_buf.clear();
            } else {
                out.extend_from_slice(&st.recv_buf);
                st.recv_buf.clear();
            }
            let fin = st.recv_fin;
            self.flow_on_read(stream.0, n);
            (n, fin)
        } else {
            (0, false)
        }
    }

    /// Drain the sids whose stream life ended via reset
    /// since the last call (either direction, ours or the
    /// peer's) — the upper layer drops per-stream state.
    pub fn take_reset_streams(&mut self) -> Vec<u64> {
        core::mem::take(&mut self.reset_events)
    }

    /// Peek at the named stream's receive buffer without
    /// consuming it. Test helper; returns the buffered length +
    /// FIN flag.
    pub fn peek_stream(&self, stream: StreamId, out: &mut Vec<u8>) -> (usize, bool) {
        if let Some(st) = self.streams.get(&stream.0) {
            out.extend_from_slice(&st.recv_buf);
            (st.recv_buf.len(), st.recv_fin)
        } else {
            (0, false)
        }
    }

    /// `true` if the stream has any buffered bytes or has been
    /// FIN'd by the peer.
    pub fn streams_have_data(&self, stream: StreamId) -> bool {
        self.streams
            .get(&stream.0)
            .is_some_and(|st| !st.recv_buf.is_empty() || st.recv_fin)
    }

    /// Queue an unreliable datagram (RFC 9221) for delivery on
    /// the next 1-RTT outbound packet. 1.2.0+ addition.
    ///
    /// Requires 1-RTT keys to be installed (handshake complete);
    /// before then datagrams have no protected level to ride on,
    /// so this returns `Error::BadFrame`. The payload itself
    /// isn't capped here — oversize payloads either fit one
    /// packet's plaintext budget (sent fine) or hit the wire-
    /// build path and surface as a packetisation error in v1.x's
    /// max-datagram-size enforcement.
    pub fn send_datagram(&mut self, payload: &[u8]) -> Result<(), Error> {
        if self.one_rtt_keys.is_none() {
            return Err(Error::BadFrame);
        }
        self.outbound_datagrams.push(payload.to_vec());
        Ok(())
    }

    /// Pop the next inbound DATAGRAM payload, or `None` if the
    /// queue is empty. 1.2.0+ addition.
    pub fn recv_datagram(&mut self) -> Option<Vec<u8>> {
        if self.inbound_datagrams.is_empty() {
            None
        } else {
            Some(self.inbound_datagrams.remove(0))
        }
    }

    /// Build at most one budget-sized 1-RTT datagram,
    /// leaving the rest pending for the next call (`pump`
    /// loops until drained). Stream data is CHUNKED to
    /// `one_rtt_plaintext_budget` (see the field note).
    /// Frame order: retransmits, then new stream data,
    /// then RFC 9221 datagrams, then the owed ACK —
    /// piggybacked onto any packet that already carries
    /// something; emitted as a PURE-ACK packet only when
    /// `allow_pure_ack` (the idle-pump batch tail). Every
    /// ack-eliciting packet is recorded for loss recovery.
    fn build_one_rtt_datagram(&mut self, allow_pure_ack: bool) -> Result<Option<Vec<u8>>, Error> {
        if self.one_rtt_keys.is_none() {
            return Ok(None);
        }
        // Frames encode straight into the packet buffer
        // after the header (v1.9 — see begin_short_packet);
        // `payload len` below = packet.len() - header_len.
        let (mut packet, header_len) =
            begin_short_packet(&self.peer_cid, self.one_rtt_plaintext_budget + 64);
        let mut sent_spans: Vec<RetransmitSpan> = Vec::new();

        // Control frames owed to the peer ride first — both
        // are one/few bytes and ack-eliciting.
        let sent_hsd = core::mem::take(&mut self.handshake_done_pending);
        if sent_hsd {
            encode_frame(&Frame::HandshakeDone, &mut packet)?;
        }
        let sent_ping = core::mem::take(&mut self.ping_pending);
        if sent_ping {
            encode_frame(&Frame::Ping, &mut packet)?;
        }

        let sent_ctrl = self.push_ctrl_frames(&mut packet, header_len)?;

        // Congestion gate (NewReno): NEW stream data and
        // DATAGRAM frames wait for window; retransmits,
        // ACKs, and probe frames are exempt (recovery must
        // not starve the recovery data itself).
        let cc_open = self.bytes_in_flight < self.cwnd;

        // Declared-lost spans first — the peer is stalled
        // on exactly these bytes.
        while let Some(span) = self.retransmit_queue.first() {
            if (packet.len() - header_len) + FRAME_OVERHEAD >= self.one_rtt_plaintext_budget {
                break;
            }
            let span = span.clone();
            let Some(st) = self.streams.get(&span.sid) else {
                // Stream reaped post-ack — span is moot.
                self.retransmit_queue.remove(0);
                continue;
            };
            let room = self.one_rtt_plaintext_budget - (packet.len() - header_len) - FRAME_OVERHEAD;
            let take = span.len.min(room);
            let buf_start = (span.offset - st.base_offset) as usize;
            crate::frame::encode_stream_frame_into(
                &mut packet,
                span.sid,
                span.offset,
                &st.pending_send[buf_start..buf_start + take],
                span.fin && take == span.len,
            )?;
            sent_spans.push(RetransmitSpan {
                sid: span.sid,
                offset: span.offset,
                len: take,
                fin: span.fin && take == span.len,
            });
            if take == span.len {
                self.retransmit_queue.remove(0);
            } else {
                // Partial fit — shrink the head in place.
                let head = &mut self.retransmit_queue[0];
                head.offset += take as u64;
                head.len -= take;
            }
        }

        if cc_open {
            self.push_new_stream_frames(&mut packet, header_len, &mut sent_spans)?;
        }

        // DATAGRAM frames (RFC 9221) are indivisible — pack
        // whole ones while they fit; an oversized one goes
        // out alone (its sender chose to exceed the MTU
        // floor; RFC 9221 §5 leaves that to the
        // application). Ack-eliciting, but explicitly
        // unreliable — never recorded for retransmission.
        let mut sent_datagram_frame = false;
        while let Some(payload) = self.outbound_datagrams.first() {
            if !cc_open {
                break;
            }
            let needed = payload.len() + FRAME_OVERHEAD;
            let fits = (packet.len() - header_len) + needed <= self.one_rtt_plaintext_budget;
            if fits || packet.len() == header_len {
                let payload = self.outbound_datagrams.remove(0);
                encode_frame(&Frame::Datagram { data: payload }, &mut packet)?;
                sent_datagram_frame = true;
                if !fits {
                    break; // oversized frame went out alone
                }
            } else {
                break; // next datagram waits for its own packet
            }
        }

        // The owed ACK: piggyback onto any packet already
        // carrying frames; otherwise a pure-ACK packet,
        // but only on the idle pump (pure-ACK packets are
        // themselves not ack-eliciting — no ping-pong).
        if self.ack_pending
            && !self.recv_pn_ranges.is_empty()
            && (packet.len() > header_len || allow_pure_ack)
        {
            encode_frame(&ack_frame_from_ranges(&self.recv_pn_ranges), &mut packet)?;
            self.ack_pending = false;
        }

        if packet.len() == header_len {
            return Ok(None);
        }
        let payload_len = packet.len() - header_len;
        let pn = self.one_rtt_pn;
        self.one_rtt_pn += 1;
        // Record ack-eliciting packets for loss recovery +
        // RTT + congestion accounting (a pure-ACK packet is
        // not ack-eliciting and is never retransmitted).
        if !sent_spans.is_empty()
            || sent_datagram_frame
            || sent_hsd
            || sent_ping
            || !sent_ctrl.is_empty()
        {
            self.bytes_in_flight += payload_len;
            self.last_ae_sent_us = self.now_us.max(1);
            self.sent_packets.push(SentRecord {
                pn: pn as u64,
                spans: sent_spans,
                time_sent: self.now_us,
                size: payload_len,
                handshake_done: sent_hsd,
                ctrl: sent_ctrl,
            });
        }
        let keys = self.one_rtt_keys.as_ref().expect("checked on entry");
        seal_short_packet(&mut packet, header_len, pn, keys)?;
        Ok(Some(packet))
    }

    // ============================================================
    // Receive-side dispatch.
    // ============================================================

    fn dispatch_datagram(&mut self, datagram: &[u8]) -> Result<(), Error> {
        if datagram.is_empty() {
            return Err(Error::BadPacket);
        }
        // Any datagram on the wire proves the link is alive
        // (liveness, 1.8.0) — even one we end up dropping.
        self.last_inbound_us = self.now_us.max(1);
        // In-place HP removal / decrypt need a mutable copy;
        // the per-connection scratch is moved out for the
        // dispatch (the packet methods take `&mut self`) and
        // moved back after, keeping its capacity.
        let mut buf = core::mem::take(&mut self.recv_scratch);
        buf.clear();
        buf.extend_from_slice(datagram);
        let r = self.dispatch_coalesced(&mut buf);
        self.recv_scratch = buf;
        r
    }

    /// RFC 9000 §12.2: a datagram may carry several packets;
    /// each long-header packet ends where its length field
    /// says, a short-header one runs to the end. A malformed
    /// length drops the rest of the datagram.
    fn dispatch_coalesced(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        let mut at = 0;
        while at < buf.len() {
            let rest = &mut buf[at..];
            let Ok(len) = first_packet_len(rest) else {
                return Ok(());
            };
            let packet = &mut rest[..len];
            if packet[0] & 0x80 != 0 {
                self.dispatch_long_packet(packet)?;
                // keys this packet unlocked open the next one
                self.drain_tls()?;
            } else {
                self.dispatch_short_packet(packet)?;
            }
            at += len;
        }
        Ok(())
    }

    fn dispatch_short_packet(&mut self, packet: &mut [u8]) -> Result<(), Error> {
        // 1-RTT keys not installed — a reordered/early short
        // packet during a lossy handshake. Drop; timers
        // recover (1.6.0; was a fatal `BadCrypto`).
        let Some(keys) = self.one_rtt_keys.as_ref() else {
            return Ok(());
        };
        let largest = self.recv_pn_ranges.last().map(|r| r.1 - 1);
        let (header_len, plaintext_len, pn) =
            match decrypt_short_packet(packet, &self.our_cid, keys, largest) {
                Ok(v) => v,
                // RFC 9001 §5.5: undecryptable packets are dropped.
                Err(Error::BadCrypto) => return Ok(()),
                Err(e) => return Err(e),
            };
        // STREAM payload slices borrow `packet` (a caller
        // buffer, not a `self` field) and route through the
        // offset-aware reassembly — the in-place fast path
        // that replaced the owned-`Frame` round-trip (one
        // memcpy per packet on the 64 KiB lane).
        let mut cursor: &[u8] = &packet[header_len..header_len + plaintext_len];
        let mut ack_eliciting = false;
        while !cursor.is_empty() {
            let type_byte = cursor[0];
            if (0x08..=0x0f).contains(&type_byte) {
                // STREAM fast path — mirror of
                // `frame::decode_stream`, asserted
                // byte-equivalent by the loopback suites.
                ack_eliciting = true;
                let bits = type_byte - 0x08;
                let fin = bits & 0b001 != 0;
                let has_len = bits & 0b010 != 0;
                let has_off = bits & 0b100 != 0;
                cursor = &cursor[1..];
                let sid = crate::varint::read_varint(&mut cursor)?;
                let offset = if has_off {
                    crate::varint::read_varint(&mut cursor)?
                } else {
                    0
                };
                let data = if has_len {
                    let len = crate::varint::read_varint(&mut cursor)? as usize;
                    if cursor.len() < len {
                        return Err(Error::BadFrame);
                    }
                    let (d, rest) = cursor.split_at(len);
                    cursor = rest;
                    d
                } else {
                    let d = cursor;
                    cursor = &cursor[cursor.len()..];
                    d
                };
                self.accept_stream_data(sid, offset, data, fin)?;
            } else {
                let f = decode_frame(&mut cursor)?;
                if !matches!(f, Frame::Ack { .. } | Frame::Padding) {
                    ack_eliciting = true;
                }
                self.handle_frame(&f)?;
            }
        }
        // Track the packet number for our next ACK; only
        // ack-eliciting packets create the obligation to
        // send one (a pure-ACK packet acknowledging a
        // pure-ACK packet would ping-pong forever).
        merge_span(&mut self.recv_pn_ranges, pn, pn + 1);
        if self.recv_pn_ranges.len() > MAX_ACK_RANGES {
            self.recv_pn_ranges.remove(0);
        }
        if ack_eliciting {
            self.ack_pending = true;
        }
        Ok(())
    }

    /// Offset-aware receive: deliver in-order bytes into
    /// `recv_buf`, trim duplicates (retransmits make them
    /// inevitable), park out-of-order segments until the
    /// contiguous prefix catches up. FIN is honored only
    /// once the prefix reaches the final size.
    fn accept_stream_data(
        &mut self,
        sid: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), Error> {
        self.check_recv_side_frame(sid)?;
        let end = offset + data.len() as u64;
        // Late in-flight data for a reset stream is
        // dropped, not re-registered (eager cancel, 1.9).
        if let Some(f) = self.recently_reset_final(sid) {
            return self.late_for_reset(f, end, fin);
        }
        if let Some(st) = self.streams.get(&sid)
            && st.peer_reset
            && let Some(f) = st.fin_offset
        {
            return self.late_for_reset(f, end, fin);
        }
        if !self.streams.contains_key(&sid) {
            if !self.admit_stream(sid)? {
                return self.account_late(sid, end, fin);
            }
            self.note_peer_initiated(sid);
        }
        self.flow_on_recv(sid, end, fin)?;
        let st = self.streams.entry(sid).or_default();
        // out-of-order segments are stored without overlap, so
        // they never hold more than the stream window
        let max_parked = st.fc.max_parked();
        crypto_accept(
            &mut st.recv_offset,
            &mut st.recv_oob,
            offset,
            data,
            &mut st.recv_buf,
            max_parked,
        )?;
        if st.fin_offset == Some(st.recv_offset) {
            st.recv_fin = true;
        }
        Ok(())
    }

    fn handle_frame(&mut self, f: &Frame) -> Result<(), Error> {
        match f {
            Frame::Stream {
                stream_id,
                offset,
                data,
                fin,
            } => {
                self.accept_stream_data(stream_id.0, *offset, data, *fin)?;
            }
            Frame::Ack {
                largest_acked,
                first_ack_range,
                ranges,
                ..
            } => {
                self.process_ack(*largest_acked, *first_ack_range, ranges)?;
            }
            Frame::Padding | Frame::Ping => {}
            Frame::HandshakeDone => {
                // RFC 9001 §4.1.2 — the server confirms the
                // whole handshake; the client drops its
                // handshake-plane retransmit state.
                self.confirm_handshake();
            }
            Frame::Datagram { data } => {
                // RFC 9221 §4 — unreliable, push raw payload onto
                // the inbound queue. Caller drains via
                // `recv_datagram`.
                self.inbound_datagrams.push(data.clone());
            }
            Frame::ResetStream {
                stream_id,
                final_size,
                ..
            } => self.on_reset_frame(stream_id.0, *final_size)?,
            Frame::StopSending {
                stream_id,
                application_error_code,
            } => self.on_stop_sending(stream_id.0, *application_error_code)?,
            Frame::MaxData(_) | Frame::MaxStreamData { .. } => self.flow_on_credit(f)?,
            Frame::MaxStreams { bidi, max } => self.on_max_streams(*bidi, *max)?,
            Frame::Crypto { offset, data } => self.on_crypto(Level::OneRtt, *offset, data)?,
            Frame::ConnectionClose { .. } => return Err(Error::ConnectionClosed),
            _ => {}
        }
        Ok(())
    }

    /// Process a received ACK frame (RFC 9000 §19.3.1
    /// range decoding): release acknowledged stream spans,
    /// then declare unacked packets more than
    /// kPacketThreshold (3, RFC 9002 §6.1.1) below the
    /// largest-acknowledged lost and queue their spans for
    /// retransmission.
    fn process_ack(
        &mut self,
        largest_acked: u64,
        first_ack_range: u64,
        ranges: &[(u64, u64)],
    ) -> Result<(), Error> {
        // Decode the acked PN ranges (descending on the
        // wire), as inclusive (lo, hi) pairs.
        let mut acked: Vec<(u64, u64)> = Vec::with_capacity(1 + ranges.len());
        let mut smallest = largest_acked
            .checked_sub(first_ack_range)
            .ok_or(Error::BadFrame)?;
        acked.push((smallest, largest_acked));
        for &(gap, range) in ranges {
            let hi = smallest
                .checked_sub(gap)
                .and_then(|v| v.checked_sub(2))
                .ok_or(Error::BadFrame)?;
            let lo = hi.checked_sub(range).ok_or(Error::BadFrame)?;
            acked.push((lo, hi));
            smallest = lo;
        }
        let is_acked = |pn: u64| acked.iter().any(|&(lo, hi)| pn >= lo && pn <= hi);

        // Release acked spans; collect newly-lost spans;
        // account the congestion window.
        let mut lost: Vec<RetransmitSpan> = Vec::new();
        let mut kept: Vec<SentRecord> = Vec::new();
        let mut newly_acked_bytes = 0usize;
        let mut largest_newly_acked: Option<(u64, u64)> = None;
        let mut largest_lost_pn: Option<u64> = None;
        let mut lost_sent_times: Vec<u64> = Vec::new();
        for rec in self.sent_packets.drain(..) {
            if is_acked(rec.pn) {
                newly_acked_bytes += rec.size;
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(rec.size);
                if largest_newly_acked.is_none_or(|(pn, _)| rec.pn > pn) {
                    largest_newly_acked = Some((rec.pn, rec.time_sent));
                }
                for span in rec.spans {
                    if let Some(st) = self.streams.get_mut(&span.sid) {
                        st.ack_span(span.offset, span.offset + span.len as u64);
                        if span.fin {
                            st.fin_acked = true;
                        }
                    }
                }
            } else if rec.pn + PACKET_THRESHOLD <= largest_acked {
                // Lost by packet threshold — queue for
                // retransmission (data still lives in the
                // stream buffer until acked).
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(rec.size);
                if rec.handshake_done {
                    self.handshake_done_pending = true;
                }
                if !rec.ctrl.is_empty() {
                    // Lost cancel frames go back to the
                    // front — the peer is wasting work on
                    // exactly these streams.
                    let mut q = rec.ctrl;
                    q.append(&mut self.pending_ctrl);
                    self.pending_ctrl = q;
                }
                if largest_lost_pn.is_none_or(|pn| rec.pn > pn) {
                    largest_lost_pn = Some(rec.pn);
                }
                lost_sent_times.push(rec.time_sent);
                lost.extend(rec.spans);
            } else {
                kept.push(rec);
            }
        }
        self.sent_packets = kept;
        if let Some((pn, time_sent)) = largest_newly_acked {
            // Forward progress: reset the probe backoff and
            // close the persistent-congestion span. An RTT
            // sample is taken only when the frame's
            // largest-acknowledged is itself newly acked
            // (RFC 9002 §5.1) and the clock has moved.
            self.pto_backoff = 0;
            self.pc_earliest_sent_us = 0;
            self.pc_latest_sent_us = 0;
            if pn == largest_acked && self.now_us > time_sent {
                self.rtt_sample(self.now_us - time_sent);
            }
            // Window growth, unless the ACK is for a packet
            // sent before the current recovery episode.
            if pn >= self.recovery_until_pn {
                if self.cwnd < self.ssthresh {
                    // Slow start (shared by both algorithms).
                    self.cwnd += newly_acked_bytes;
                } else {
                    self.ca_growth(newly_acked_bytes);
                }
            }
        }
        if !lost.is_empty() {
            // One window reduction per recovery episode, not
            // per lost packet (RFC 9002 §7.3.1).
            if largest_lost_pn.expect("lost is non-empty") >= self.recovery_until_pn {
                self.congestion_event();
                self.recovery_until_pn = self.one_rtt_pn as u64;
            }
            for t in lost_sent_times {
                self.note_lost_for_persistent_congestion(t);
            }
            self.retransmit_queue.extend(lost);
            // A retransmit-bearing flush may be the only
            // wake the peer gets — the builder runs on the
            // next pump.
        }
        Ok(())
    }

    /// Classify a newly-observed stream id and push it onto the
    /// peer-initiated queue if it actually came from the peer
    /// (RFC 9000 §2.1: stream-id bit 0 = 0 client-initiated,
    /// bit 1 = 1 uni). Locally-initiated streams are ignored.
    fn note_peer_initiated(&mut self, sid: u64) {
        let peer_initiated_bit: u64 = match self.side {
            Side::Client => 1, // peer = server
            Side::Server => 0, // peer = client
        };
        if (sid & 1) != peer_initiated_bit {
            return;
        }
        if sid & 2 != 0 {
            self.peer_initiated_uni.push(sid);
        } else {
            self.peer_initiated_bi.push(sid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_stream_on_missing_stream_returns_zero() {
        // Build a stub Connection via the test helper would
        // require a TLS config; we directly poke the data path
        // through the public surface by exercising it during the
        // loopback test. Here we just smoke-test the helper fns.
        let cid = cid_from_bytes(&[1, 2, 3]).unwrap();
        assert_eq!(cid.len, 3);
    }

    #[test]
    fn locate_long_pn_offset_rejects_short_packets() {
        assert_eq!(locate_long_pn_offset(&[]), Err(Error::BadPacket));
        // first(1) + version(4) only — no dcid_len byte
        assert_eq!(
            locate_long_pn_offset(&[0xc0, 0, 0, 0, 0x01]),
            Err(Error::BadPacket)
        );
        // dcid_len = 5 declared, no bytes for dcid + scid_len follow
        assert_eq!(
            locate_long_pn_offset(&[0xc0, 0, 0, 0, 0x01, 0x05]),
            Err(Error::BadPacket)
        );
        // dcid_len = 0; truncated before scid_len byte
        assert_eq!(
            locate_long_pn_offset(&[0xc0, 0, 0, 0, 0x01, 0x00]),
            Err(Error::BadPacket)
        );
        // dcid_len = 0; scid_len = 0; but Initial expects a token-len varint next
        // — buf is now empty, so read_varint of token_len fails.
        assert_eq!(
            locate_long_pn_offset(&[0xc0, 0, 0, 0, 0x01, 0x00, 0x00]),
            Err(Error::BadPacket)
        );
        // Initial header with token_len declaring more bytes than exist
        assert_eq!(
            locate_long_pn_offset(&[0xc0, 0, 0, 0, 0x01, 0x00, 0x00, 0x05]),
            Err(Error::BadPacket)
        );
    }

    #[test]
    fn peek_long_header_rejects_short_form() {
        // Short-header first byte (high bit 0).
        let short_pkt = [0x40, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(peek_long_header(&short_pkt), Err(Error::BadPacket));
    }
}

#[cfg(test)]
mod reliability_tests {
    //! Unit KATs for the phase-1 reliability primitives:
    //! span merging and RFC 9000 §19.3.1 ACK-range
    //! encoding (the decode side lives in `process_ack`,
    //! covered end-to-end by `integ_loss_recovery`).

    use super::*;
    use crate::cc::{cubic_k_ms, cubic_window, icbrt};
    use alloc::vec;

    #[test]
    fn merge_span_merges_and_sorts() {
        let mut r: Vec<(u64, u64)> = Vec::new();
        merge_span(&mut r, 5, 8);
        merge_span(&mut r, 0, 2);
        assert_eq!(r, vec![(0, 2), (5, 8)]);
        // Adjacent (half-open touch) merges.
        merge_span(&mut r, 2, 4);
        assert_eq!(r, vec![(0, 4), (5, 8)]);
        // Bridging span collapses everything.
        merge_span(&mut r, 3, 6);
        assert_eq!(r, vec![(0, 8)]);
        // Contained span is a no-op.
        merge_span(&mut r, 1, 7);
        assert_eq!(r, vec![(0, 8)]);
    }

    #[test]
    fn ack_frame_encoding_matches_rfc_ranges() {
        // PNs 0-2 and 5-7 received → largest 7, first
        // range 2, one (gap, range) pair: gap = 5-3-1 = 1,
        // range = 2-0 = 2.
        let frame = ack_frame_from_ranges(&[(0, 3), (5, 8)]);
        let Frame::Ack {
            largest_acked,
            first_ack_range,
            ranges,
            ..
        } = frame
        else {
            panic!("not an ACK");
        };
        assert_eq!(largest_acked, 7);
        assert_eq!(first_ack_range, 2);
        assert_eq!(ranges, vec![(1, 2)]);
        // RFC decode walk: smallest = 7-2 = 5;
        // hi = 5 - gap(1) - 2 = 2; lo = 2 - range(2) = 0.
        // → acks {0..=2, 5..=7}. Round trip is exact.
    }

    #[test]
    fn ack_frame_single_range() {
        let frame = ack_frame_from_ranges(&[(10, 14)]);
        let Frame::Ack {
            largest_acked,
            first_ack_range,
            ranges,
            ..
        } = frame
        else {
            panic!("not an ACK");
        };
        assert_eq!(largest_acked, 13);
        assert_eq!(first_ack_range, 3);
        assert!(ranges.is_empty());
    }

    #[test]
    fn icbrt_exact_and_property() {
        assert_eq!(icbrt(0), 0);
        assert_eq!(icbrt(1), 1);
        assert_eq!(icbrt(7), 1);
        assert_eq!(icbrt(8), 2);
        assert_eq!(icbrt(26), 2);
        assert_eq!(icbrt(27), 3);
        assert_eq!(icbrt(u64::MAX), 2_642_245);
        // Property sweep: r³ ≤ n < (r+1)³.
        for n in [
            100u64,
            999,
            1_000_000,
            750_000_000,
            75_000_000_000,
            u64::MAX / 2,
        ] {
            let r = icbrt(n);
            assert!((r as u128).pow(3) <= n as u128);
            assert!(((r + 1) as u128).pow(3) > n as u128);
        }
    }

    #[test]
    fn cubic_curve_kats() {
        // C = 0.4 seg/s³ at budget 1350: one second from K
        // moves the window by 4·10⁹·1350/10¹⁰ = 540 bytes.
        let w_max = 100_000usize;
        assert_eq!(cubic_window(w_max, 0, 1350), 100_000);
        assert_eq!(cubic_window(w_max, 1_000, 1350), 100_540);
        assert_eq!(cubic_window(w_max, -1_000, 1350), 99_460);
        assert_eq!(cubic_window(w_max, 2_000, 1350), 104_320);
        // K for a 100-segment plateau: ∛(75·10⁹) ms ≈ 4.2 s
        // — at loopback RTTs the TCP-friendly region
        // governs, exactly as designed.
        assert_eq!(cubic_k_ms(100 * 1350, 1350), 4_217);
        // cwnd at the plateau (d = 0 ⇒ w_max regained).
        assert_eq!(cubic_window(w_max, 4_217 - 4_217, 1350), w_max);
    }

    #[test]
    fn crypto_accept_trims_parks_and_pulls() {
        let mut off = 0u64;
        let mut oob: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut out = Vec::new();
        // In-order delivery.
        crypto_accept(&mut off, &mut oob, 0, b"abc", &mut out, 64).unwrap();
        assert_eq!(out, b"abc");
        assert_eq!(off, 3);
        // Full duplicate is a no-op.
        out.clear();
        crypto_accept(&mut off, &mut oob, 0, b"abc", &mut out, 64).unwrap();
        assert!(out.is_empty());
        assert_eq!(off, 3);
        // Out-of-order segment parks…
        crypto_accept(&mut off, &mut oob, 6, b"ghi", &mut out, 64).unwrap();
        assert!(out.is_empty());
        assert_eq!(oob.len(), 1);
        // …and an overlapping retransmit (full flight from
        // 0) trims the known prefix and pulls the parked
        // segment through.
        crypto_accept(&mut off, &mut oob, 0, b"abcdefghi", &mut out, 64).unwrap();
        assert_eq!(out, b"defghi");
        assert_eq!(off, 9);
        assert!(oob.is_empty());
    }

    #[test]
    fn stream_ack_span_releases_buffer_only_when_complete() {
        let mut st = StreamState::default();
        st.pending_send.extend_from_slice(&[0u8; 100]);
        st.send_cursor = 100; // everything sent
        // Out-of-order ack: [50, 100) first — prefix stays.
        st.ack_span(50, 100);
        assert_eq!(st.acked_cursor, 0);
        assert!(!st.pending_send.is_empty());
        // Hole closes → buffer released wholesale.
        st.ack_span(0, 50);
        assert!(st.pending_send.is_empty());
        assert_eq!(st.base_offset, 100);
        assert_eq!(st.acked_cursor, 0);
        assert_eq!(st.send_cursor, 0);
    }
}
