// gRPC over h2 with TLS 1.3: the client and server entry points
// over the TLS transport middleware.

use super::{ConnectedChannel, H2ClientInner, H2Connection};
use crate::transport_common::TlsTransport;
use crate::{RpcError, Server};
use alloc::boxed::Box;
use alloc::string::ToString;
use grpcx_crypto::TlsConfig;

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
