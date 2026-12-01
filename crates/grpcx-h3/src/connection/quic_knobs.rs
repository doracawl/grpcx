//! Pass-throughs to the QUIC connection: datagram budget,
//! liveness, handshake deadline and timers, and raw-stream
//! reset bookkeeping.

use super::Connection;
use alloc::vec::Vec;
use grpcx_quic::StreamId;

impl Connection {
    /// Set the underlying QUIC 1-RTT plaintext budget per
    /// datagram — the caller asserts the resulting datagram
    /// size fits the path MTU (loopback links can go far
    /// beyond the 1350 default).
    pub fn set_datagram_budget(&mut self, plaintext_budget: usize) {
        self.quic.set_datagram_budget(plaintext_budget);
    }

    /// Link-liveness passthrough to L4 (1.7.0): quiet-link
    /// keepalive probe interval + no-inbound death bound,
    /// in µs. See [`grpcx_quic::QuicConnection::set_keepalive_us`]
    /// / [`grpcx_quic::QuicConnection::set_idle_timeout_us`].
    pub fn set_link_liveness_us(&mut self, keepalive_us: u64, idle_timeout_us: u64) {
        self.quic.set_keepalive_us(keepalive_us);
        self.quic.set_idle_timeout_us(idle_timeout_us);
    }

    /// Server handshake bound in µs, see
    /// [`grpcx_quic::QuicConnection::set_handshake_timeout_us`].
    pub fn set_handshake_timeout_us(&mut self, timeout_us: u64) {
        self.quic.set_handshake_timeout_us(timeout_us);
    }

    /// Earliest QUIC deadline (µs on the pump clock), see
    /// [`grpcx_quic::QuicConnection::next_deadline_us`].
    pub fn next_deadline_us(&self) -> Option<u64> {
        self.quic.next_deadline_us()
    }

    /// Reset our sending side of a raw stream and stop the
    /// peer's (RESET_STREAM + STOP_SENDING with `code`).
    pub fn reset_stream_raw(&mut self, sid: StreamId, code: u64) {
        self.quic.cancel_stream(sid, code);
    }

    /// Start collecting the ids of raw (non-request) streams
    /// whose life ended by RESET_STREAM or STOP_SENDING, for
    /// [`take_raw_resets`](Self::take_raw_resets). A caller that
    /// turns this on must drain it.
    pub fn track_raw_resets(&mut self) {
        self.raw_resets.get_or_insert_with(Vec::new);
    }

    /// Drain the raw streams that ended since the last call.
    pub fn take_raw_resets(&mut self) -> Vec<u64> {
        self.raw_resets
            .as_mut()
            .map(core::mem::take)
            .unwrap_or_default()
    }
}
