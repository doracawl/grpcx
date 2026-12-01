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
            addr,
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
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    #[cfg(target_os = "linux")]
    const SOCKET: (i32, i32) = (1, 7);
    #[cfg(target_os = "macos")]
    const SOCKET: (i32, i32) = (0xffff, 0x1001);

    unsafe extern "C" {
        fn setsockopt(
            fd: i32,
            level: i32,
            name: i32,
            val: *const core::ffi::c_void,
            len: u32,
        ) -> i32;
    }

    fn small_send_buffer(s: &std::net::TcpStream) {
        let bytes: i32 = 4096;
        // SAFETY: a pointer to a live i32 and its size
        let r = unsafe {
            setsockopt(
                s.as_raw_fd(),
                SOCKET.0,
                SOCKET.1,
                core::ptr::from_ref(&bytes).cast(),
                4,
            )
        };
        assert_eq!(r, 0);
    }

    /// A server handshake whose flight the client does not read
    /// queues what the socket refuses and returns, instead of
    /// waiting for room inside the runtime worker driving it.
    #[test]
    fn a_server_handshake_never_waits_for_socket_room() {
        let params = rcgen::CertificateParams::new(vec!["loopback.example".into()]).unwrap();
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let der = cert.der().to_vec();
        // a chain far larger than both socket buffers
        let chain: Vec<&[u8]> = (0..4096).map(|_| der.as_slice()).collect();
        let server_cfg = TlsConfig::server(&chain, &kp.serialize_der()).unwrap();
        let client_cfg = TlsConfig::client();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        small_send_buffer(&accepted);
        let mut server = TlsTransport::accept_stream(accepted, &server_cfg).unwrap();
        let mut hs = ClientHandshake::new(&client_cfg, "loopback.example").unwrap();
        client.write_all(&hs.take_handshake_bytes()).unwrap();

        let t0 = Instant::now();
        let mut backlog = 0;
        while backlog == 0 && t0.elapsed() < Duration::from_secs(2) {
            assert_eq!(server.recv().unwrap(), None);
            backlog = server.flush().unwrap();
        }
        let took = t0.elapsed();
        assert!(backlog > 0, "the flight fit the socket buffers");
        assert!(
            took < Duration::from_secs(2),
            "the handshake waited {took:?}"
        );
        drop(client);
    }
}
