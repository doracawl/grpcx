// gRPC over h2 with TLS 1.3: the transport middleware and the
// server entry points.

use super::{ConnectedChannel, DatagramTransport, H2ClientInner, H2Connection, TcpTransport};
use crate::{RpcError, Server};
use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;
use grpcx_crypto::{ClientHandshake, ServerHandshake, TlsConfig, TlsConnection};

fn map_tls(_e: grpcx_crypto::TlsError) -> RpcError {
    RpcError::Transport("tls: protocol error")
}

enum TlsState {
    HandshakingClient(ClientHandshake),
    HandshakingServer(ServerHandshake),
    Open(TlsConnection),
    /// Transient during promotion — never observable
    /// outside `advance`.
    Poisoned,
}

/// [`DatagramTransport`] middleware: TLS 1.3 over a
/// non-blocking TCP stream. The handshake advances
/// lazily through `send` / `recv` calls (the blocking
/// facades' drive loop), so neither side ever blocks a
/// multi-connection accept loop.
pub struct TlsTransport {
    tcp: TcpTransport,
    state: TlsState,
    /// App data queued while the handshake is still in
    /// flight (e.g. the h2 preface emitted by the first
    /// pump) — flushed on promotion.
    pending_out: Vec<u8>,
    /// Plaintext rustls buffered during the handshake
    /// tail (a peer can pipeline app data right behind
    /// its Finished) — drained ahead of fresh reads.
    inbox: Vec<u8>,
    /// Server side: driven by a runtime task, so the handshake
    /// queues its bytes instead of waiting for socket room.
    queued: bool,
}

impl TlsTransport {
    /// Client side: TCP connect + lazy TLS handshake
    /// toward `server_name`. The config should carry
    /// the desired ALPN (gRPC servers expect `h2`).
    pub fn connect(addr: &str, config: &TlsConfig, server_name: &str) -> Result<Self, RpcError> {
        let tcp = TcpTransport::connect(addr)?;
        let hs = ClientHandshake::new(config, server_name).map_err(map_tls)?;
        Ok(TlsTransport {
            tcp,
            state: TlsState::HandshakingClient(hs),
            pending_out: Vec::new(),
            inbox: Vec::new(),
            queued: false,
        })
    }

    /// Server side: wrap an accepted stream.
    pub fn accept_stream(
        stream: std::net::TcpStream,
        config: &TlsConfig,
    ) -> Result<Self, RpcError> {
        let tcp = TcpTransport::from_stream(stream)?;
        let hs = ServerHandshake::new(config).map_err(map_tls)?;
        Ok(TlsTransport {
            tcp,
            state: TlsState::HandshakingServer(hs),
            pending_out: Vec::new(),
            inbox: Vec::new(),
            queued: true,
        })
    }

    fn handshaking(&self) -> bool {
        matches!(
            self.state,
            TlsState::HandshakingClient(_) | TlsState::HandshakingServer(_)
        )
    }

    /// One non-blocking handshake step: flush pending
    /// handshake bytes, feed whatever the wire has, and
    /// promote (+ flush queued app data) on completion.
    fn advance(&mut self) -> Result<(), RpcError> {
        loop {
            let (out, complete) = match &mut self.state {
                TlsState::HandshakingClient(hs) => (hs.take_handshake_bytes(), hs.is_complete()),
                TlsState::HandshakingServer(hs) => (hs.take_handshake_bytes(), hs.is_complete()),
                _ => return Ok(()),
            };
            if !out.is_empty() && self.queued {
                self.tcp.send_queued(&out)?;
            } else if !out.is_empty() {
                self.tcp.send(&out)?;
            }
            if complete {
                let conn = match core::mem::replace(&mut self.state, TlsState::Poisoned) {
                    TlsState::HandshakingClient(hs) => hs.into_connection(),
                    TlsState::HandshakingServer(hs) => hs.into_connection(),
                    other => {
                        self.state = other;
                        return Ok(());
                    }
                }
                .map_err(map_tls)?;
                self.state = TlsState::Open(conn);
                // Drain plaintext the peer pipelined
                // behind its Finished.
                if let TlsState::Open(conn) = &mut self.state {
                    let residual = conn.decrypt_app_data(&[]).map_err(map_tls)?;
                    self.inbox.extend_from_slice(&residual);
                }
                // Flush app data queued during the
                // handshake.
                if !self.pending_out.is_empty() {
                    let pending = core::mem::take(&mut self.pending_out);
                    if self.queued {
                        self.send_queued(&pending)?;
                    } else {
                        self.send(&pending)?;
                    }
                }
                return Ok(());
            }
            match self.tcp.recv()? {
                Some(chunk) => {
                    let r = match &mut self.state {
                        TlsState::HandshakingClient(hs) => hs.process_handshake_bytes(&chunk),
                        TlsState::HandshakingServer(hs) => hs.process_handshake_bytes(&chunk),
                        _ => Ok(()),
                    };
                    r.map_err(map_tls)?;
                }
                None => return Ok(()), // wire idle; resume on next call
            }
        }
    }
}

impl DatagramTransport for TlsTransport {
    fn send(&mut self, chunk: &[u8]) -> Result<(), RpcError> {
        if self.handshaking() {
            self.pending_out.extend_from_slice(chunk);
            return self.advance();
        }
        let TlsState::Open(conn) = &mut self.state else {
            return Err(RpcError::Transport("tls: connection poisoned"));
        };
        let wire = conn.encrypt_app_data(chunk).map_err(map_tls)?;
        self.tcp.send(&wire)
    }

    fn send_queued(&mut self, chunk: &[u8]) -> Result<(), RpcError> {
        if self.handshaking() {
            self.pending_out.extend_from_slice(chunk);
            return self.advance();
        }
        let TlsState::Open(conn) = &mut self.state else {
            return Err(RpcError::Transport("tls: connection poisoned"));
        };
        let wire = conn.encrypt_app_data(chunk).map_err(map_tls)?;
        self.tcp.send_queued(&wire)
    }

    fn flush(&mut self) -> Result<usize, RpcError> {
        self.tcp.flush()
    }

    fn shutdown_write(&mut self) {
        // close_notify first: without it the peer cannot tell this
        // end from a cut connection (RFC 8446 §6.1)
        if let TlsState::Open(conn) = &mut self.state {
            let alert = conn.close_notify();
            if self.tcp.send_queued(&alert).is_err() || self.tcp.flush() != Ok(0) {
                return; // not written whole: a FIN now would cut it
            }
        }
        self.tcp.shutdown_write();
    }

    fn recv(&mut self) -> Result<Option<Vec<u8>>, RpcError> {
        if self.handshaking() {
            self.advance()?;
            if self.handshaking() {
                return Ok(None);
            }
        }
        if !self.inbox.is_empty() {
            return Ok(Some(core::mem::take(&mut self.inbox)));
        }
        let TlsState::Open(conn) = &mut self.state else {
            return Err(RpcError::Transport("tls: connection poisoned"));
        };
        match self.tcp.recv()? {
            Some(cipher) => Ok(Some(conn.decrypt_app_data(&cipher).map_err(map_tls)?)),
            None => Ok(None),
        }
    }

    // Park on the underlying TCP socket — correct in
    // every TLS state: handshake progress and app data
    // alike arrive as wire bytes (`advance` flushes
    // pending handshake output before the drive loop
    // ever goes idle, and a non-empty `inbox` means
    // the previous recv progressed, so no park).
    fn wait_readable(&mut self, timeout: core::time::Duration) -> Result<bool, RpcError> {
        self.tcp.wait_readable(timeout)
    }
}

impl ConnectedChannel {
    /// Connect to a gRPC-over-h2 (TLS) server at
    /// `addr` (`"host:port"` TCP). `tls` should carry
    /// ALPN `h2` (what gRPC servers negotiate) and the
    /// roots that verify `server_name`.
    pub fn connect_h2(
        addr: &str,
        tls: &TlsConfig,
        server_name: &str,
        authority: &str,
    ) -> Result<Self, RpcError> {
        let transport = TlsTransport::connect(addr, tls, server_name)?;
        let channel = crate::Channel::connect_h2_session(authority);
        Ok(ConnectedChannel::new(channel, Box::new(transport)))
    }
}

impl crate::Channel {
    /// Open a sans-IO h2-over-TLS session — the same
    /// H/2 state machine as h2c; TLS lives in the
    /// transport middleware ([`TlsTransport`]).
    pub fn connect_h2_session(authority: &str) -> Self {
        crate::Channel {
            transport: crate::TransportKind::H2,
            #[cfg(feature = "transport-h3")]
            h3: None,
            #[cfg(feature = "transport-ws-mux")]
            wsmux: None,
            h2: Some(H2ClientInner {
                conn: H2Connection::new_client(),
                authority: authority.to_string(),
                epoch: std::time::Instant::now(),
            }),
            #[cfg(feature = "transport-tcp-mux")]
            tcpmux: None,
        }
    }
}

impl Server {
    /// Bind a TCP listener and serve gRPC-over-h2
    /// (TLS) until `stop` flips. Per-connection TLS
    /// handshakes advance non-blockingly inside the
    /// shared accept loop.
    pub fn listen_h2_until(
        &self,
        addr: &str,
        tls: &TlsConfig,
        stop: &core::sync::atomic::AtomicBool,
    ) -> Result<(), RpcError> {
        crate::transport_common::serve_tcp_until_with(
            self,
            crate::transport_common::bind_tcp(addr)?,
            stop,
            |s| s.accept_h2c(),
            |stream| TlsTransport::accept_stream(stream, tls),
        )
    }

    /// [`listen_h2_until`](Self::listen_h2_until)
    /// without a stop flag — serves forever.
    pub fn listen_h2(&self, addr: &str, tls: &TlsConfig) -> Result<(), RpcError> {
        let stop = core::sync::atomic::AtomicBool::new(false);
        self.listen_h2_until(addr, tls, &stop)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[path = "transport_h2_tls_tests.rs"]
mod tests;
