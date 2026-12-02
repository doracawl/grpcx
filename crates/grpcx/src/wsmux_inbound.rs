// Inbound side of a ws-mux server connection: WebSocket frames
// into mux frames, and mux frames into streams and calls.

use super::super::binary_frame;
use super::{WsMuxServerConn, WsServerState};
use crate::RpcError;
use crate::mux::{
    MUX_DATA, MUX_HEADERS, MUX_PING, MUX_PONG, MUX_RST, MUX_TRAILERS, decode_mux_frame,
    encode_mux_frame, route_mux_frame,
};
use crate::stream::mux_calls::{INITIAL_BODY, MAX_CALLS};
use alloc::vec::Vec;
use grpcx_ws::ReassemblyOutput;

/// Largest WebSocket message (one mux frame) the server takes,
/// whole or in fragments: a message of the largest size a call
/// accepts, with its gRPC prefix and mux header. A frame header
/// declaring more is refused before its payload is buffered.
/// A server with only streaming services takes the largest of
/// their caps instead (`StreamingService::max_message`).
pub(super) fn max_ws_message(server: &crate::Server) -> usize {
    server.largest_message() + 16
}

/// The value of header `name` (ASCII, any case) in an HTTP/1.1
/// request head. Repeated lines are joined with `, ` in the order
/// they came (RFC 9110 §5.3), so in a list header such as
/// X-Forwarded-For the entry a proxy added on a new line of its own
/// stays last.
pub(super) fn header(head: &[u8], name: &str) -> Option<alloc::string::String> {
    let text = core::str::from_utf8(head).ok()?;
    let mut out: Option<alloc::string::String> = None;
    for line in text.split("\r\n").skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case(name) {
            continue;
        }
        match out.as_mut() {
            Some(o) => {
                o.push_str(", ");
                o.push_str(v.trim());
            }
            None => out = Some(v.trim().into()),
        }
    }
    out
}

impl WsMuxServerConn {
    /// Decode every whole WS message and route its mux frame. A
    /// frame or message past the link's cap closes the link with
    /// 1009 (message too big).
    pub(super) fn drain(&mut self) -> Result<(), RpcError> {
        use grpcx_ws::WsError;
        loop {
            let (frame, used) = match grpcx_ws::decode_frame_max(&self.in_buf, self.max_ws) {
                Ok(r) => r,
                Err(WsError::Truncated) => return Ok(()),
                Err(WsError::PayloadTooLarge) => {
                    self.close_too_big();
                    return Ok(());
                }
                Err(_) => return Err(RpcError::Transport("ws: bad frame")),
            };
            self.in_buf.drain(..used);
            match self.reasm.feed(frame) {
                Ok(ReassemblyOutput::Message(msg)) => self.on_mux(&msg.payload)?,
                Ok(_) => {}
                Err(WsError::PayloadTooLarge) => {
                    self.close_too_big();
                    return Ok(());
                }
                Err(_) => return Err(RpcError::Transport("ws: protocol error")),
            }
        }
    }

    fn close_too_big(&mut self) {
        let payload = grpcx_ws::encode_close_payload(
            Some(grpcx_ws::CloseCode::MessageTooLarge),
            "message too big",
        );
        let mut wire = Vec::new();
        grpcx_ws::encode_frame(
            &grpcx_ws::Frame {
                fin: true,
                opcode: grpcx_ws::Opcode::Close,
                payload,
                ..grpcx_ws::Frame::default()
            },
            &mut wire,
        );
        self.out_queue.push(wire);
        self.in_buf = Vec::new();
        self.state = WsServerState::Closing;
        self.calls
            .fail_all(RpcError::Transport("ws-mux: message too big"));
    }

    /// A Close went out: the link only reads until it ends.
    pub(super) fn closing(&self) -> bool {
        matches!(self.state, WsServerState::Closing)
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
        let before = self.body_len(sid);
        route_mux_frame(&mut self.streams, msg)?;
        if !self.calls.windowed {
            self.charge_body(sid, before);
        }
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
    /// MAX_CALLS streams and calls are open. A HEADERS for an id
    /// already used is answered with RST so the peer's call ends
    /// instead of waiting; other frames for a stream that ended
    /// are dropped; DATA or TRAILERS for an id that never opened
    /// breaks a windowed link (any frame but PING / PONG on the
    /// reserved id 0 fails to decode before it gets here).
    fn admit(&mut self, sid: u32, ty: u8) -> Result<bool, RpcError> {
        match ty {
            MUX_HEADERS => {
                let fresh = sid > self.max_opened;
                self.max_opened = self.max_opened.max(sid);
                if !fresh || self.streams.len() + self.calls.len() >= MAX_CALLS {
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
}
