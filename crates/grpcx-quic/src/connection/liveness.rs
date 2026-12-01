//! Link liveness, the server's handshake deadline, the wakeup
//! deadline a driver parks on, and the server's
//! anti-amplification limit (RFC 9000 §8.1).

use super::Connection;
use crate::Error;
use crate::initial::Side;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// Default bound on a server handshake, from the connection's
/// first timed pump; independent of the liveness settings.
pub(super) const DEFAULT_HANDSHAKE_TIMEOUT_US: u64 = 10_000_000;
/// RFC 9000 §8.1: before the client's address is validated a
/// server sends at most this many times the bytes it received.
const AMPLIFICATION_FACTOR: u64 = 3;
/// Datagrams held back by the amplification limit; more are
/// dropped (the handshake timer re-sends their content).
const MAX_HELD: usize = 16;

/// Server-side handshake guards.
pub(super) struct Guard {
    /// The peer's address is validated (always for a client).
    pub(super) validated: bool,
    received: u64,
    sent: u64,
    held: VecDeque<Vec<u8>>,
    pub(super) handshake_timeout_us: u64,
    /// Absolute handshake deadline (0 = not anchored yet).
    pub(super) handshake_deadline_us: u64,
}

impl Guard {
    pub(super) fn new(side: Side) -> Self {
        Guard {
            validated: side == Side::Client,
            received: 0,
            sent: 0,
            held: VecDeque::new(),
            handshake_timeout_us: DEFAULT_HANDSHAKE_TIMEOUT_US,
            handshake_deadline_us: 0,
        }
    }

    pub(super) fn on_received(&mut self, n: usize) {
        if !self.validated {
            self.received += n as u64;
        }
    }

    /// Hold back what an unvalidated server may not send yet,
    /// and release what it may.
    pub(super) fn gate(&mut self, out: &mut Vec<Vec<u8>>) {
        if self.validated {
            // held datagrams go first, nothing is capped any more
            if !self.held.is_empty() {
                let fresh = core::mem::take(out);
                out.extend(self.held.drain(..));
                out.extend(fresh);
            }
            return;
        }
        for d in out.drain(..) {
            if self.held.len() < MAX_HELD {
                self.held.push_back(d);
            }
        }
        let budget = AMPLIFICATION_FACTOR * self.received;
        while let Some(d) = self.held.front() {
            if self.sent + d.len() as u64 > budget {
                break;
            }
            self.sent += d.len() as u64;
            out.push(self.held.pop_front().expect("front checked"));
        }
    }
}

impl Connection {
    /// Earliest armed probe timer (µs on the caller's clock): a
    /// 1-RTT probe or a handshake resend; `None` when nothing
    /// awaits acknowledgment.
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

    /// Earliest deadline at which a timed pump has work:
    /// [`next_wakeup_us`](Self::next_wakeup_us), a keepalive, the
    /// idle timeout or the server handshake deadline. A driver
    /// may park until then.
    pub fn next_deadline_us(&self) -> Option<u64> {
        let mut deadline = self.next_wakeup_us();
        let mut arm = |t: u64| deadline = Some(deadline.map_or(t, |d: u64| d.min(t)));
        if !self.established && self.guard.handshake_deadline_us > 0 {
            arm(self.guard.handshake_deadline_us);
        }
        if self.established && self.last_inbound_us > 0 {
            // a PING already sent for this quiet spell moves the
            // next one on, or a vanished peer would read as a
            // deadline in the past until the idle timeout
            let probe_from = self.last_inbound_us.max(self.last_keepalive_us);
            arm(probe_from.saturating_add(self.keepalive_us));
            arm(self.last_inbound_us.saturating_add(self.idle_timeout_us));
        }
        deadline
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

    /// Server: bound the handshake (µs, default 10 s) from the
    /// first timed pump, whatever the liveness settings; past
    /// it `pump_at` returns [`Error::Timeout`]. A router that
    /// starts a connection per Initial relies on this to end
    /// connections for Initials nobody completes.
    pub fn set_handshake_timeout_us(&mut self, timeout_us: u64) {
        self.guard.handshake_timeout_us = timeout_us.max(1);
        if self.guard.handshake_deadline_us > 0 {
            self.guard.handshake_deadline_us = self.now_us.max(1).saturating_add(timeout_us);
        }
    }

    /// Link-liveness check (1.8.0), on the caller's clock.
    /// Quiet past the keepalive interval → queue a PING;
    /// no inbound past the idle timeout → the link is
    /// dead. Any inbound datagram resets both. Frozen
    /// clock (untimed pumps) = liveness off, like every
    /// other timer — except the server handshake deadline,
    /// which the first timed pump anchors.
    pub(super) fn check_liveness(&mut self) -> Result<(), Error> {
        let now = self.now_us;
        if now == 0 {
            return Ok(());
        }
        if self.side == Side::Server && !self.established {
            let g = &mut self.guard;
            if g.handshake_deadline_us == 0 {
                g.handshake_deadline_us = now.saturating_add(g.handshake_timeout_us);
            } else if now >= g.handshake_deadline_us {
                return Err(Error::Timeout);
            }
        }
        // Gap forgiveness: liveness verdicts are only valid
        // under continuous driving. A pump gap wider than the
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
}
