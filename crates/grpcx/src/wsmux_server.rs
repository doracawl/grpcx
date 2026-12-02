// Server side of `grpcx/ws-mux`: the upgrade, request dispatch
// into the registered services, and streaming calls. A client
// that offers the window subprotocol gets per-stream windows:
// every call on such a link runs through the streaming
// machinery so its DATA stays within credit both ways.

use super::{binary_frame, find_header_end};
use crate::mux::{RecvStream, WS_MUX_WINDOW_PROTOCOL, dispatch_one_mux, encode_mux_frame};
use crate::stream::mux_calls::MuxCalls;
use crate::{RpcError, Server, parse_request_headers};
use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec::Vec;
use grpcx_ws::{Handshake, Reassembler};

enum WsServerState {
    AwaitUpgrade,
    Open,
    /// A Close was queued: nothing more goes out, and the peer's
    /// bytes are read and dropped until the link ends.
    Closing,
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
    /// Bytes the streaming calls may still hand over before the
    /// driver makes room (see `limit_output`).
    out_room: usize,
    /// Largest WebSocket message taken (see `inbound`).
    max_ws: usize,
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
        let max_ws = inbound::max_ws_message(self);
        WsMuxServerConn {
            state: WsServerState::AwaitUpgrade,
            in_buf: Vec::new(),
            out_queue: Vec::new(),
            reasm: Reassembler::with_max_message(max_ws),
            streams: BTreeMap::new(),
            liveness,
            calls: MuxCalls::new(false),
            cx: None,
            max_opened: 0,
            out_room: usize::MAX,
            max_ws,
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
        if matches!(self.state, WsServerState::Closing) {
            return Ok(Vec::new());
        }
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
            if let Some(cx) = self.cx.as_mut() {
                cx.peer.origin = inbound::header(&head, "origin");
                cx.peer.forwarded_for = inbound::header(&head, "x-forwarded-for");
            }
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
            if matches!(self.state, WsServerState::Closing) {
                // the Close is the last frame
                return Ok(core::mem::take(&mut self.out_queue));
            }
        }
        self.flush_calls();
        if self.liveness.check(self.is_ready(), "ws-mux: link dead")? {
            let ping = encode_mux_frame(0, crate::mux::MUX_PING, false, &[]);
            self.out_queue.push(binary_frame(ping, None));
        }

        Ok(core::mem::take(&mut self.out_queue))
    }

    /// Open streams and calls (tests).
    #[cfg(test)]
    pub(crate) fn open_streams(&self) -> usize {
        self.streams.len() + self.calls.len()
    }

    /// Request body bytes held in streams no call took yet (tests).
    #[cfg(test)]
    pub(crate) fn held_bodies(&self) -> usize {
        self.streams.values().map(|st| st.body.len()).sum()
    }

    /// Queue every streaming call's outbound frames.
    fn flush_calls(&mut self) -> bool {
        let mut frames = Vec::new();
        let progressed = self.calls.flush(&mut frames, &mut self.out_room);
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
            let st = bodies::take_stream(&mut self.streams, &self.calls, sid);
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
        if matches!(self.state, WsServerState::Closing) {
            return Ok(0);
        }
        let mut dispatched = self.start_calls(server);
        let ready: Vec<u32> = self
            .streams
            .iter()
            .filter(|(_, st)| st.leading.is_some() && st.end_seen)
            .map(|(sid, _)| *sid)
            .collect();
        for sid in ready {
            let st = bodies::take_stream(&mut self.streams, &self.calls, sid);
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

#[path = "wsmux_bodies.rs"]
mod bodies;
#[path = "wsmux_inbound.rs"]
mod inbound;
#[path = "wsmux_listen.rs"]
mod listen;

#[cfg(test)]
#[path = "wsmux_close_tests.rs"]
mod close_tests;
#[cfg(test)]
#[path = "wsmux_server_tests.rs"]
mod tests;
