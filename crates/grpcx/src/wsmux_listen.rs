// The TCP serve loop's view of a ws-mux server connection, and the
// listening entry points.

use super::WsMuxServerConn;
use crate::{RpcError, Server};

impl crate::transport_common::TcpServeConn for WsMuxServerConn {
    fn pump(&mut self, incoming: Option<&[u8]>) -> Result<Vec<Vec<u8>>, RpcError> {
        WsMuxServerConn::pump(self, incoming)
    }
    fn dispatch(&mut self, server: &Server) -> Result<usize, RpcError> {
        WsMuxServerConn::dispatch(self, server)
    }
    fn attach(&mut self, cx: crate::stream::ConnCtx) {
        self.cx = Some(cx);
    }
    fn limit_output(&mut self, room: usize) {
        self.out_room = room;
    }
    fn next_wait(&self) -> Option<core::time::Duration> {
        // a closing link skips its liveness check (see `tick`) and
        // the serve loop bounds how long it lives
        if self.closing() {
            return None;
        }
        self.liveness.next_wait(self.is_ready())
    }
    fn closing(&self) -> bool {
        WsMuxServerConn::closing(self)
    }
    fn tick(&mut self) -> Result<(), RpcError> {
        if self.closing() {
            return Ok(());
        }
        if self.liveness.check(self.is_ready(), "ws-mux: link dead")? {
            let ping = crate::mux::encode_mux_frame(0, crate::mux::MUX_PING, false, &[]);
            self.out_queue.push(super::super::binary_frame(ping, None));
        }
        Ok(())
    }
}

impl Server {
    /// Bind a TCP listener and serve `grpcx/ws-mux` until
    /// `stop` flips — the threaded L2-Runtime accept loop
    /// (one task per connection), same as the other TCP
    /// transports.
    pub fn listen_ws_mux_until(
        &self,
        addr: &str,
        stop: &core::sync::atomic::AtomicBool,
    ) -> Result<(), RpcError> {
        crate::transport_common::serve_tcp_until(self, addr, stop, |s| s.accept_ws_mux())
    }

    /// [`listen_ws_mux_until`](Self::listen_ws_mux_until) on a
    /// listener the caller bound — bind port 0 and read
    /// `local_addr` first to know the address before serving.
    /// The listener is switched to nonblocking mode.
    pub fn listen_ws_mux_on_until(
        &self,
        listener: std::net::TcpListener,
        stop: &core::sync::atomic::AtomicBool,
    ) -> Result<(), RpcError> {
        crate::transport_common::serve_tcp_on_until(self, listener, stop, |s| s.accept_ws_mux())
    }

    /// [`listen_ws_mux_until`](Self::listen_ws_mux_until)
    /// without a stop flag — serves forever.
    pub fn listen_ws_mux(&self, addr: &str) -> Result<(), RpcError> {
        let stop = core::sync::atomic::AtomicBool::new(false);
        self.listen_ws_mux_until(addr, &stop)
    }

    /// `grpcx/ws-mux` over TLS 1.3 — per-connection TLS
    /// handshakes advance non-blockingly inside the shared
    /// accept loop, exactly like
    /// [`listen_h2_until`](Self::listen_h2_until).
    #[cfg(feature = "transport-ws-mux-tls")]
    pub fn listen_ws_mux_tls_until(
        &self,
        addr: &str,
        tls: &grpcx_crypto::TlsConfig,
        stop: &core::sync::atomic::AtomicBool,
    ) -> Result<(), RpcError> {
        crate::transport_common::serve_tcp_until_with(
            self,
            crate::transport_common::bind_tcp(addr)?,
            stop,
            |s| s.accept_ws_mux(),
            |stream| crate::TlsTransport::accept_stream(stream, tls),
        )
    }

    /// [`listen_ws_mux_tls_until`](Self::listen_ws_mux_tls_until)
    /// without a stop flag — serves forever.
    #[cfg(feature = "transport-ws-mux-tls")]
    pub fn listen_ws_mux_tls(
        &self,
        addr: &str,
        tls: &grpcx_crypto::TlsConfig,
    ) -> Result<(), RpcError> {
        let stop = core::sync::atomic::AtomicBool::new(false);
        self.listen_ws_mux_tls_until(addr, tls, &stop)
    }
}
