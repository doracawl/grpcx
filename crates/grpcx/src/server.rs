// The server-side service registry.

use crate::{RpcError, Service, TransportKind};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// What a server's admission check keeps for a connection it lets
/// in; dropped when the connection ends.
pub type Admitted = Box<dyn core::any::Any + Send>;

/// A server's admission check: see [`Server::set_admit`].
pub type AdmitFn = dyn Fn(core::net::SocketAddr) -> Option<Admitted> + Send + Sync;

/// Server-side dispatcher that owns a set of [`Service`]
/// trait objects and accepts incoming connections.
///
/// Cloning is cheap and shares the service registry (the
/// tonic-`Router` shape) — the threaded TCP serve loop
/// hands each connection task its own `Server` clone.
#[derive(Default, Clone)]
pub struct Server {
    services: alloc::sync::Arc<Vec<Box<dyn Service + Send + Sync>>>,
    /// Passive idle GC (0.25): a connection with no
    /// inbound traffic for this long is reaped by its
    /// serve task. `None` (default) = never — the
    /// server-side-liveness-off decision stands; this is
    /// reaping, not probing.
    max_connection_idle: Option<core::time::Duration>,
    /// See [`set_max_send_stall`](Self::set_max_send_stall);
    /// `None`: the default.
    max_send_stall: Option<core::time::Duration>,
    #[cfg(any(feature = "transport-h3", feature = "transport-ws-mux"))]
    streaming: alloc::sync::Arc<Vec<Box<dyn crate::StreamingService>>>,
    /// Wakeups of parked connection tasks, all serve loops.
    wakeups: alloc::sync::Arc<core::sync::atomic::AtomicU64>,
    /// See [`set_admit`](Self::set_admit).
    admit: Option<alloc::sync::Arc<AdmitFn>>,
    /// See [`set_first_call_within`](Self::set_first_call_within).
    first_call_within: Option<core::time::Duration>,
}

impl Server {
    /// Construct a fresh server with no registered
    /// services.
    pub fn new() -> Self {
        Self::default()
    }

    /// Opt into passive idle-connection GC: serve-loop
    /// connections with no inbound traffic and no call
    /// served for `idle` are reaped (task exits). The
    /// blocking client does NOT auto-reconnect — a reaped
    /// client's next call fails and the caller
    /// re-establishes. `None` (default) keeps them forever.
    pub fn set_max_connection_idle(&mut self, idle: Option<core::time::Duration>) {
        self.max_connection_idle = idle;
    }

    /// Check every new connection by its peer address.  The TCP
    /// listeners (h2c, h2 over TLS, tcp-mux v1 and v2, ws-mux and
    /// ws-mux over TLS) do it at accept, before any byte of the
    /// connection is read and so before its TLS handshake starts.
    /// The QUIC listeners (h3 and WebTransport) do it once the
    /// client's address is validated, when the server has already
    /// sent its first TLS flight.  UDS and shared memory have no
    /// peer address and never run it.
    ///
    /// The source address of a client Initial is the sender's
    /// claim, and anyone can claim any address, so a QUIC
    /// connection is checked only when the client shows it got the
    /// server's first flight at that address: its first packet
    /// addressed to the connection id the server picked, which an
    /// off-path sender cannot know (RFC 9000 §8.1).  Until then the
    /// connection is one of at most 1024 unvalidated ones per
    /// listener, kept apart from what the check counts: when they
    /// are all taken the oldest is dropped for the new one, and an
    /// unvalidated one ends at its handshake timeout (10 s).  So a
    /// flood of forged Initials does not reach the check, but it can
    /// keep new clients out: one is dropped when 1024 newer Initials
    /// arrive before its answer, which takes about 1024 of them per
    /// round trip (plus the time its task waits to run).  Connections
    /// already validated are not affected.  grpcx sends no stateless
    /// Retry (RFC 9000 §8.1.2), which would be the remedy.
    ///
    /// `None` refuses the connection: a TCP connection is closed at
    /// once, a QUIC one is dropped without a word.  What `admit`
    /// returns for a connection it lets in is kept until that
    /// connection ends, so dropping it can count the connection
    /// out.  `admit` runs on the accepting thread (the router's for
    /// QUIC): keep it short.
    pub fn set_admit(
        &mut self,
        admit: impl Fn(core::net::SocketAddr) -> Option<Admitted> + Send + Sync + 'static,
    ) {
        self.admit = Some(alloc::sync::Arc::new(admit));
    }

    /// Close a connection that has started no call `within` of its
    /// accept (for QUIC, of its first Initial), its handshakes
    /// included: on h2c, h2 over TLS, tcp-mux v1, ws-mux, ws-mux over
    /// TLS, h3 and WebTransport, not on tcp-mux v2, UDS and shared
    /// memory.  A QUIC client that answers keepalives is otherwise
    /// never idle.  A deadline of the connection's task, not a timer
    /// of its own.  `None` (default) keeps such connections until the
    /// idle limit, if any.
    pub fn set_first_call_within(&mut self, within: Option<core::time::Duration>) {
        self.first_call_within = within;
    }

    #[cfg(any(
        feature = "transport-h3",
        feature = "transport-h2",
        feature = "transport-tcp-mux",
        feature = "transport-ws-mux"
    ))]
    pub(crate) fn admit_fn(&self) -> Option<&AdmitFn> {
        self.admit.as_deref()
    }

    #[cfg(any(
        feature = "transport-h3",
        feature = "transport-h2",
        feature = "transport-tcp-mux",
        feature = "transport-ws-mux"
    ))]
    pub(crate) fn first_call_within(&self) -> Option<core::time::Duration> {
        self.first_call_within
    }

    // read by the serve loops only
    #[cfg(any(
        feature = "transport-h3",
        feature = "transport-h2",
        feature = "transport-tcp-mux",
        feature = "transport-ws-mux"
    ))]
    pub(crate) fn max_connection_idle(&self) -> Option<core::time::Duration> {
        self.max_connection_idle
    }

    /// How long a TCP serve-loop connection (h2c, tcp-mux, ws-mux)
    /// keeps a peer that takes none of the bytes it has queued for
    /// it once that queue is full (1 MiB): the connection then
    /// neither reads nor produces, so without this limit a peer
    /// that stops reading and writing would hold it forever.
    /// Default 30 s; `Duration::MAX` keeps such peers.
    pub fn set_max_send_stall(&mut self, stall: core::time::Duration) {
        self.max_send_stall = Some(stall);
    }

    // read by the TCP serve loop only
    #[cfg(any(
        feature = "transport-h2",
        feature = "transport-tcp-mux",
        feature = "transport-ws-mux"
    ))]
    pub(crate) fn max_send_stall(&self) -> core::time::Duration {
        self.max_send_stall
            .unwrap_or(core::time::Duration::from_secs(30))
    }

    /// Register a service. The server walks the
    /// registered services' [`Service::name`]s on each
    /// incoming RPC to find the dispatcher.
    ///
    /// # Panics
    ///
    /// Panics if called while a serve loop is running (the
    /// registry is shared with live connection tasks).
    /// Register every service first, then serve; once all
    /// serve loops have stopped, registration re-opens.
    pub fn register(&mut self, svc: Box<dyn Service + Send + Sync>) {
        alloc::sync::Arc::get_mut(&mut self.services)
            .expect("grpcx: register while a serve loop is running")
            .push(svc);
    }

    /// How many times a parked connection task of this server's
    /// serve loops woke up (traffic, a streaming call, a timer).
    /// An idle connection without timers adds nothing.
    pub fn connection_wakeups(&self) -> u64 {
        self.wakeups.load(core::sync::atomic::Ordering::Relaxed)
    }

    // read by the serve loops only
    #[cfg(any(
        feature = "transport-h3",
        feature = "transport-h2",
        feature = "transport-tcp-mux",
        feature = "transport-ws-mux"
    ))]
    pub(crate) fn wakeup_counter(&self) -> &alloc::sync::Arc<core::sync::atomic::AtomicU64> {
        &self.wakeups
    }

    /// Register a streaming service: each call runs its handler
    /// as a task while messages flow both ways (h3, WebTransport
    /// and ws-mux serve loops). A streaming service answers
    /// before a plain one of the same name.
    ///
    /// # Panics
    ///
    /// Same as [`register`](Self::register).
    #[cfg(any(feature = "transport-h3", feature = "transport-ws-mux"))]
    pub fn register_streaming(&mut self, svc: Box<dyn crate::StreamingService>) {
        alloc::sync::Arc::get_mut(&mut self.streaming)
            .expect("grpcx: register while a serve loop is running")
            .push(svc);
    }

    /// Largest message any call of this server takes: with no
    /// plain service, the largest of the streaming services' caps.
    #[cfg(feature = "transport-ws-mux")]
    pub(crate) fn largest_message(&self) -> usize {
        let default = crate::stream::DEFAULT_MAX_MESSAGE;
        if !self.services.is_empty() {
            return default;
        }
        let caps = self.streaming.iter().map(|s| s.max_message());
        caps.max().unwrap_or(default)
    }

    #[cfg(any(feature = "transport-h3", feature = "transport-ws-mux"))]
    pub(crate) fn has_streaming(&self) -> bool {
        !self.streaming.is_empty()
    }

    #[cfg(any(feature = "transport-h3", feature = "transport-ws-mux"))]
    pub(crate) fn find_streaming(&self, name: &str) -> Option<&dyn crate::StreamingService> {
        self.streaming
            .iter()
            .map(Box::as_ref)
            .find(|s| s.name() == name)
    }

    /// Bind to `addr` and serve registered services over
    /// `transport`. Blocks until the server shuts down.
    ///
    /// # v0.x implementation status
    ///
    /// v0.1 ships the API surface only — this function
    /// panics with `unimplemented!()`. Per-transport
    /// accept loops land at v0.3 (`grpcx/h3`), v0.6
    /// (`grpcx/ws-mux`).
    pub fn listen(&self, _addr: &str, _transport: TransportKind) -> Result<(), RpcError> {
        unimplemented!("use Server::listen_h3(addr, tls) / listen_h3_until")
    }

    /// Number of registered services. Exposed so callers
    /// can sanity-check their service-registration phase.
    pub fn service_count(&self) -> usize {
        self.services.len()
    }

    /// Route an incoming RPC's service name to its
    /// registered dispatcher.
    #[cfg(any(
        feature = "transport-h3",
        feature = "transport-ws-mux",
        feature = "transport-h2",
        feature = "transport-tcp-mux",
        feature = "transport-uds"
    ))]
    pub(crate) fn find_service(&self, name: &str) -> Option<&(dyn Service + Send + Sync)> {
        self.services
            .iter()
            .map(Box::as_ref)
            .find(|s| s.name() == name)
    }
}
