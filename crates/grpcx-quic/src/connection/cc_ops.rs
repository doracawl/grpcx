//! Congestion-window laws: reduction on a congestion event,
//! congestion-avoidance growth (NewReno / CUBIC), and the
//! persistent-congestion collapse.

use super::{Connection, MIN_CWND_PACKETS, PERSISTENT_CONGESTION_PTOS};
use crate::cc::{CongestionAlgorithm, cubic_k_ms, cubic_window};

impl Connection {
    /// One congestion event per recovery episode: reduce
    /// the window by the algorithm's β and re-anchor its
    /// growth state.
    pub(super) fn congestion_event(&mut self) {
        let floor = MIN_CWND_PACKETS * self.one_rtt_plaintext_budget;
        match self.cc_algo {
            CongestionAlgorithm::NewReno => {
                self.ssthresh = (self.cwnd / 2).max(floor);
                self.cwnd = self.ssthresh;
            }
            CongestionAlgorithm::Cubic => {
                // Fast convergence (RFC 9438 §4.6): a second
                // reduction before regaining the old plateau
                // lowers the plateau itself.
                self.cubic_w_max = if self.cwnd < self.cubic_w_max {
                    self.cwnd * 17 / 20
                } else {
                    self.cwnd
                };
                self.ssthresh = (self.cwnd * 7 / 10).max(floor);
                self.cwnd = self.ssthresh;
                self.cubic_w_est = self.cwnd;
                self.cubic_epoch_start_us = 0;
            }
        }
    }

    /// Congestion-avoidance growth for `acked` newly-acked
    /// bytes (slow start is shared and lives at the call
    /// site).
    pub(super) fn ca_growth(&mut self, acked: usize) {
        let budget = self.one_rtt_plaintext_budget;
        match self.cc_algo {
            CongestionAlgorithm::NewReno => {
                self.cwnd += (budget * acked) / self.cwnd.max(1);
            }
            CongestionAlgorithm::Cubic => {
                if self.cubic_epoch_start_us == 0 {
                    // Anchor the epoch at the first CA ack
                    // after a congestion event (or after
                    // slow start overshoots ssthresh with
                    // no event history).
                    self.cubic_epoch_start_us = self.now_us.max(1);
                    if self.cubic_w_max <= self.cwnd {
                        self.cubic_w_max = self.cwnd;
                        self.cubic_k_ms = 0;
                    } else {
                        self.cubic_k_ms = cubic_k_ms(self.cubic_w_max, budget);
                    }
                    if self.cubic_w_est == 0 {
                        self.cubic_w_est = self.cwnd;
                    }
                }
                // TCP-friendly region estimator (Reno-rate).
                self.cubic_w_est += (budget * acked) / self.cubic_w_est.max(1);
                // Cubic target at t + srtt (the RFC's
                // look-ahead), clamped to [cwnd, 1.5·cwnd].
                let t_ms =
                    (self.now_us.saturating_sub(self.cubic_epoch_start_us) + self.srtt_us) / 1_000;
                let d_ms = t_ms as i64 - self.cubic_k_ms as i64;
                let w_cubic = cubic_window(self.cubic_w_max, d_ms, budget);
                if w_cubic < self.cubic_w_est {
                    // TCP-friendly region: never slower
                    // than Reno (governs at loopback RTTs,
                    // where K is seconds away).
                    self.cwnd = self.cwnd.max(self.cubic_w_est);
                } else {
                    let target = w_cubic.clamp(self.cwnd, self.cwnd + self.cwnd / 2);
                    self.cwnd += ((target - self.cwnd) * acked) / self.cwnd.max(1);
                }
            }
        }
    }

    /// Persistent congestion (RFC 9002 §7.6): fold a lost
    /// packet's send time into the open span; collapse the
    /// window once the span exceeds 3 × PTO. PTO-harvested
    /// packets count too — they are never "declared lost"
    /// by an ACK (they leave the ledger at harvest), and a
    /// blackout produces ONLY those.
    pub(super) fn note_lost_for_persistent_congestion(&mut self, time_sent: u64) {
        if time_sent == 0 {
            // Untimed traffic — the detector stays dark.
            return;
        }
        if self.pc_earliest_sent_us == 0 {
            self.pc_earliest_sent_us = time_sent;
        } else {
            self.pc_earliest_sent_us = self.pc_earliest_sent_us.min(time_sent);
        }
        self.pc_latest_sent_us = self.pc_latest_sent_us.max(time_sent);
        let span = self.pc_latest_sent_us - self.pc_earliest_sent_us;
        if span > PERSISTENT_CONGESTION_PTOS * self.pto_us() {
            // The path was dead across the whole span:
            // minimum window, slow start from scratch
            // (ssthresh untouched, per the RFC pseudocode).
            self.cwnd = MIN_CWND_PACKETS * self.one_rtt_plaintext_budget;
            self.cubic_w_max = 0;
            self.cubic_w_est = 0;
            self.cubic_epoch_start_us = 0;
            self.pc_earliest_sent_us = 0;
            self.pc_latest_sent_us = 0;
        }
    }
}
