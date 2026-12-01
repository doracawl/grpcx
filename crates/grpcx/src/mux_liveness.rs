// Link liveness (0.17) — the shared mux-shell atom.

use crate::RpcError;

/// Per-connection liveness state for the mux transports
/// (tcp-mux / ws-mux — both are L10-resident, so wall
/// clock is used directly). Same semantics as the L4/h2
/// atoms: any inbound bytes prove the link; quiet past the
/// keepalive interval sends a [`MUX_PING`](super::MUX_PING); no inbound
/// past the idle timeout is death.
pub(crate) struct LinkLiveness {
    keepalive: core::time::Duration,
    idle_timeout: core::time::Duration,
    started: Option<std::time::Instant>,
    last_inbound: Option<std::time::Instant>,
    last_ping: Option<std::time::Instant>,
    /// Previous check time (gap forgiveness — see `check`).
    last_check: Option<std::time::Instant>,
}

impl LinkLiveness {
    pub(crate) fn new() -> Self {
        LinkLiveness {
            keepalive: core::time::Duration::from_micros(2_500_000),
            idle_timeout: core::time::Duration::from_micros(10_000_000),
            started: None,
            last_inbound: None,
            last_ping: None,
            last_check: None,
        }
    }

    pub(crate) fn configure(
        &mut self,
        keepalive: core::time::Duration,
        idle_timeout: core::time::Duration,
    ) {
        self.keepalive = keepalive;
        self.idle_timeout = idle_timeout;
    }

    /// Inbound bytes observed — the liveness proof.
    pub(crate) fn on_inbound(&mut self) {
        self.last_inbound = Some(std::time::Instant::now());
    }

    /// Per-pump check. `Err` = the link is dead;
    /// `Ok(true)` = a keepalive PING is due now (`ready`
    /// gates pinging before the shell handshake is up —
    /// death still applies, bounding a handshake against a
    /// dead peer).
    pub(crate) fn check(&mut self, ready: bool, dead_msg: &'static str) -> Result<bool, RpcError> {
        let now = std::time::Instant::now();
        let started = *self.started.get_or_insert(now);
        let mut anchor = self.last_inbound.map_or(started, |i| i.max(started));
        // Gap forgiveness: a check gap wider than the keepalive
        // means the driver wasn't watching (a blocking caller
        // between calls). Each gap is charged one keepalive, not
        // excused whole: a driver whose every pump comes late
        // (a loaded box) must still see a dead link die.
        if let Some(prev) = self.last_check {
            let gap = now.duration_since(prev);
            if gap > self.keepalive && anchor < prev {
                anchor = (anchor + (gap - self.keepalive)).min(now);
                self.last_inbound = Some(anchor);
            }
        }
        self.last_check = Some(now);
        let quiet = now.duration_since(anchor);
        if quiet >= self.idle_timeout {
            return Err(RpcError::Transport(dead_msg));
        }
        if ready
            && quiet >= self.keepalive
            && self
                .last_ping
                .is_none_or(|p| now.duration_since(p) >= self.keepalive)
        {
            self.last_ping = Some(now);
            return Ok(true);
        }
        Ok(false)
    }

    /// Time until the next check has something to do (a probe or
    /// the death verdict); `None` when both are off. Before the link
    /// is `ready` no probe goes out (see `check`), so only the death
    /// verdict counts.
    #[cfg(feature = "transport-ws-mux")]
    pub(crate) fn next_wait(&self, ready: bool) -> Option<core::time::Duration> {
        let anchor = self.last_inbound.or(self.started)?;
        let probe = self.last_ping.map_or(anchor, |p| p.max(anchor));
        let due = [
            probe.checked_add(self.keepalive).filter(|_| ready),
            anchor.checked_add(self.idle_timeout),
        ];
        let at = due.into_iter().flatten().min()?;
        Some(at.saturating_duration_since(std::time::Instant::now()))
    }
}
