// Server side of `grpcx/ws-mux`: the upgrade, request dispatch
// into the registered services, and streaming calls. A client
// that offers the window subprotocol gets per-stream windows:
// every call on such a link runs through the streaming
// machinery so its DATA stays within credit both ways.

use super::{binary_frame, find_header_end};
use crate::mux::{
    MUX_DATA, MUX_HEADERS, MUX_PING, MUX_PONG, MUX_RST, MUX_TRAILERS, RecvStream,
    WS_MUX_WINDOW_PROTOCOL, decode_mux_frame, dispatch_one_mux, encode_mux_frame, route_mux_frame,
};
use crate::stream::mux_calls::{INITIAL_BODY, MAX_CALLS, MuxCalls};
use crate::{RpcError, Server, parse_request_headers};
use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec::Vec;
use grpcx_ws::{Handshake, Reassembler, ReassemblyOutput};

enum WsServerState {
    AwaitUpgrade,
    Open,
}

/// Server side of one `grpcx/ws-mux` connection
/// (sans-IO). Constructed by [`Server::accept_ws_mux`],
/// driven with [`pump`](Self::pump) +
/// [`dispatch`](Self::dispatch).
pub struct WsMuxServerConn {
    state: WsServerState,
    in_buf: Vec<u8>,
    out_queue: Vec<Vec<u8>>,
    reasm: Reassembler,
    streams: BTreeMap<u32, RecvStream>,
    liveness: crate::mux::LinkLiveness,
    calls: MuxCalls,
    cx: Option<crate::stream::ConnCtx>,
    /// Highest stream id that opened (ids ascend).
    max_opened: u32,
}

impl Drop for WsMuxServerConn {
    fn drop(&mut self) {
        self.calls
            .fail_all(RpcError::Transport("ws-mux: connection closed"));
    }
}

impl Server {
    /// Create the server side of a ws-mux connection. The
    /// caller shuttles bytes between the returned
    /// [`WsMuxServerConn`] and its peer (TCP once the IO
    /// runtime lands; in-memory in tests).
    pub fn accept_ws_mux(&self) -> WsMuxServerConn {
        let mut liveness = crate::mux::LinkLiveness::new();
        // Server-side liveness OFF by default — see
        // `Server::accept_h3`.
        liveness.configure(core::time::Duration::MAX, core::time::Duration::MAX);
        WsMuxServerConn {
            state: WsServerState::AwaitUpgrade,
            in_buf: Vec::new(),
            out_queue: Vec::new(),
            reasm: Reassembler::new(),
            streams: BTreeMap::new(),
            liveness,
            calls: MuxCalls::new(false),
            cx: None,
            max_opened: 0,
        }
    }
}

impl WsMuxServerConn {
    /// `true` once the WS upgrade completed.
    pub fn is_ready(&self) -> bool {
        matches!(self.state, WsServerState::Open)
    }

    /// Tune this connection's link-liveness atom — see
    /// [`Channel::set_link_liveness`](crate::Channel::set_link_liveness).
    pub fn set_link_liveness(
        &mut self,
        keepalive: core::time::Duration,
        idle_timeout: core::time::Duration,
    ) {
        self.liveness.configure(keepalive, idle_timeout);
    }

    /// Feed inbound bytes (or `None`) and collect outbound
    /// byte chunks.
    pub fn pump(&mut self, incoming: Option<&[u8]>) -> Result<Vec<Vec<u8>>, RpcError> {
        if let Some(bytes) = incoming
            && !bytes.is_empty()
        {
            self.liveness.on_inbound();
            self.in_buf.extend_from_slice(bytes);
        }

        if matches!(self.state, WsServerState::AwaitUpgrade)
            && let Some(end) = find_header_end(&self.in_buf)
        {
            let head: Vec<u8> = self.in_buf.drain(..end).collect();
            let hs = grpcx_ws::parse_client_handshake_request(&head)
                .map_err(|_| RpcError::Transport("ws: bad upgrade request"))?;
            // windows only with a client that asked for them,
            // and only where streaming calls can run
            let windowed =
                self.cx.is_some() && hs.subprotocols.iter().any(|p| p == WS_MUX_WINDOW_PROTOCOL);
            self.calls = MuxCalls::new(windowed);
            let resp_hs = Handshake {
                accept_key: grpcx_ws::derive_accept_key(&hs.request_key),
                subprotocols: if windowed {
                    alloc::vec![WS_MUX_WINDOW_PROTOCOL.to_string()]
                } else {
                    Vec::new()
                },
                ..Handshake::default()
            };
            let resp = grpcx_ws::build_server_handshake_response(&resp_hs);
            self.out_queue.push(resp.into_bytes());
            self.state = WsServerState::Open;
        }

        if matches!(self.state, WsServerState::Open) {
            self.drain()?;
        }
        self.flush_calls();
        if self.liveness.check(self.is_ready(), "ws-mux: link dead")? {
            let ping = encode_mux_frame(0, crate::mux::MUX_PING, false, &[]);
            self.out_queue.push(binary_frame(ping, None));
        }

        Ok(core::mem::take(&mut self.out_queue))
    }

    /// Decode every whole WS message and route its mux frame.
    fn drain(&mut self) -> Result<(), RpcError> {
        loop {
            let (frame, used) = match grpcx_ws::decode_frame(&self.in_buf) {
                Ok(r) => r,
                Err(grpcx_ws::WsError::Truncated) => return Ok(()),
                Err(_) => return Err(RpcError::Transport("ws: bad frame")),
            };
            self.in_buf.drain(..used);
            match self.reasm.feed(frame) {
                Ok(ReassemblyOutput::Message(msg)) => self.on_mux(&msg.payload)?,
                Ok(_) => {}
                Err(_) => return Err(RpcError::Transport("ws: protocol error")),
            }
        }
    }

    fn on_mux(&mut self, msg: &[u8]) -> Result<(), RpcError> {
        let (sid, ty, end, payload) = decode_mux_frame(msg)?;
        if ty == MUX_PING || ty == MUX_PONG {
            if let Some(pong) = route_mux_frame(&mut self.streams, msg)? {
                self.out_queue.push(binary_frame(pong, None));
            }
            return Ok(());
        }
        if let Some(r) = self.calls.route(sid, ty, end, payload) {
            return r;
        }
        if !self.streams.contains_key(&sid) && !self.admit(sid, ty)? {
            return Ok(());
        }
        route_mux_frame(&mut self.streams, msg)?;
        if self.calls.windowed
            && ty == MUX_DATA
            && self
                .streams
                .get(&sid)
                .is_some_and(|st| st.body.len() > INITIAL_BODY)
        {
            return Err(RpcError::Codec("mux: data beyond the granted window"));
        }
        Ok(())
    }

    /// Whether a frame for `sid`, which has no state, may create
    /// some: only a HEADERS that opens a new id while fewer than
    /// MAX_CALLS streams and calls are open. Frames for a stream
    /// that ended are dropped; DATA or TRAILERS for an id that
    /// never opened breaks a windowed link.
    fn admit(&mut self, sid: u32, ty: u8) -> Result<bool, RpcError> {
        match ty {
            MUX_HEADERS if sid > self.max_opened => {
                self.max_opened = sid;
                if self.streams.len() + self.calls.len() >= MAX_CALLS {
                    let rst = encode_mux_frame(sid, MUX_RST, false, &[]);
                    self.out_queue.push(binary_frame(rst, None));
                    return Ok(false);
                }
                Ok(true)
            }
            MUX_DATA | MUX_TRAILERS if sid > self.max_opened && self.calls.windowed => {
                Err(RpcError::Codec("mux: data on a stream that never opened"))
            }
            _ => Ok(false),
        }
    }

    /// Open streams and calls (tests).
    #[cfg(test)]
    pub(crate) fn open_streams(&self) -> usize {
        self.streams.len() + self.calls.len()
    }

    /// Queue every streaming call's outbound frames.
    fn flush_calls(&mut self) -> bool {
        let mut frames = Vec::new();
        let progressed = self.calls.flush(&mut frames);
        for f in frames {
            // server→client frames go unmasked (RFC 6455 §5.1)
            self.out_queue.push(binary_frame(f, None));
        }
        progressed
    }

    /// Start streaming calls for new streams: those addressed to
    /// a streaming service, and on a windowed link every stream.
    fn start_calls(&mut self, server: &Server) -> usize {
        let Some(cx) = self.cx.as_ref() else {
            return 0;
        };
        if !self.calls.windowed && !server.has_streaming() {
            return 0;
        }
        let new: Vec<u32> = self
            .streams
            .iter()
            .filter(|(_, st)| st.leading.is_some())
            .map(|(sid, _)| *sid)
            .collect();
        let mut started = 0;
        for sid in new {
            let leading = self.streams[&sid].leading.as_ref().expect("filtered");
            let Ok((service, method, meta)) = parse_request_headers(leading) else {
                continue; // the plain path answers the bad request
            };
            let shared =
                match crate::stream::start_server_call(server, cx, &service, &method, &meta) {
                    Some(s) => s,
                    None if self.calls.windowed => {
                        let budget = self.calls.budget();
                        crate::stream::start_batch_call(server, cx, service, method, meta, budget)
                    }
                    None => continue,
                };
            let st = self.streams.remove(&sid).expect("listed above");
            // admit() keeps streams and calls together within MAX_CALLS
            self.calls.insert(sid, shared, false, st);
            started += 1;
        }
        started
    }

    /// Dispatch every stream whose request is complete
    /// (headers + END_STREAM), after starting streaming calls.
    /// Returns the number of RPCs dispatched or started, plus
    /// one when streaming calls moved data.
    pub fn dispatch(&mut self, server: &Server) -> Result<usize, RpcError> {
        let mut dispatched = self.start_calls(server);
        let ready: Vec<u32> = self
            .streams
            .iter()
            .filter(|(_, st)| st.leading.is_some() && st.end_seen)
            .map(|(sid, _)| *sid)
            .collect();
        for sid in ready {
            let st = self.streams.remove(&sid).expect("collected above");
            for mux in dispatch_one_mux(server, sid, st)? {
                // server→client frames go unmasked (RFC 6455 §5.1)
                self.out_queue.push(binary_frame(mux, None));
            }
            dispatched += 1;
        }
        if self.flush_calls() {
            dispatched += 1;
        }
        Ok(dispatched)
    }
}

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
    #[cfg(feature = "transport-h2-tls")]
    pub fn listen_ws_mux_tls_until(
        &self,
        addr: &str,
        tls: &grpcx_crypto::TlsConfig,
        stop: &core::sync::atomic::AtomicBool,
    ) -> Result<(), RpcError> {
        crate::transport_common::serve_tcp_until_with(
            self,
            addr,
            stop,
            |s| s.accept_ws_mux(),
            |stream| crate::TlsTransport::accept_stream(stream, tls),
        )
    }

    /// [`listen_ws_mux_tls_until`](Self::listen_ws_mux_tls_until)
    /// without a stop flag — serves forever.
    #[cfg(feature = "transport-h2-tls")]
    pub fn listen_ws_mux_tls(
        &self,
        addr: &str,
        tls: &grpcx_crypto::TlsConfig,
    ) -> Result<(), RpcError> {
        let stop = core::sync::atomic::AtomicBool::new(false);
        self.listen_ws_mux_tls_until(addr, tls, &stop)
    }
}

#[cfg(test)]
#[path = "wsmux_server_tests.rs"]
mod tests;
