// Streaming calls on the mux grammar (ws-mux links, and one
// call per WebTransport stream). On a ws-mux link that agreed
// on windows, every stream's DATA in each direction is limited
// by credit the receiver grants with WINDOW frames as its
// application reads, so one stalled reader holds back only its
// own stream and the sender's memory stays within the window.

use super::call::{IN_CAP, OutEnd, Shared};
use crate::mux::{
    MUX_DATA, MUX_HEADERS, MUX_RST, MUX_TRAILERS, MUX_WINDOW, decode_header_list,
    encode_header_list, encode_mux_frame,
};
use crate::{Metadata, RpcError, Status, StatusCode, encode_response_headers, encode_trailers};
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Credit each direction of a stream starts with on a windowed
/// link, and the receive window a reader keeps open.
pub(crate) const WINDOW: u64 = IN_CAP as u64;
/// Unread bytes past the window at which a call on a link
/// without windows fails rather than grow further.
const UNWINDOWED_OVERFILL: u64 = 8 << 20;
/// Largest DATA frame produced.
const MAX_DATA_FRAME: usize = 64 * 1024;

pub(crate) struct MuxCall {
    pub(crate) shared: Arc<Shared>,
    client: bool,
    windowed: bool,
    leading_seen: bool,
    headers_sent: bool,
    pub(crate) in_done: bool,
    pub(crate) out_done: bool,
    send_credit: u64,
    recv_limit: u64,
    reset_pending: bool,
}

fn status(code: StatusCode, msg: &str) -> Status {
    Status {
        code,
        message: msg.into(),
    }
}

fn trailers_end(meta: &Metadata) -> Result<Metadata, Status> {
    match crate::parse_trailers(meta) {
        Ok((s, t)) if s.code == StatusCode::Ok => Ok(t),
        Ok((s, _)) => Err(s),
        Err(_) => Err(status(StatusCode::Internal, "malformed trailers")),
    }
}

impl MuxCall {
    pub(crate) fn new(shared: Arc<Shared>, client: bool, windowed: bool) -> Self {
        MuxCall {
            shared,
            client,
            windowed,
            leading_seen: !client,
            headers_sent: client,
            in_done: false,
            out_done: false,
            send_credit: WINDOW,
            recv_limit: WINDOW,
            reset_pending: false,
        }
    }

    #[cfg(feature = "transport-ws-mux")]
    pub(crate) fn finished(&self) -> bool {
        self.in_done && self.out_done
    }

    /// One inbound frame for this stream. `Err` is a link-level
    /// violation (the caller closes the link).
    pub(crate) fn on_frame(&mut self, ty: u8, end: bool, payload: &[u8]) -> Result<(), RpcError> {
        match ty {
            MUX_WINDOW => {
                let n = <[u8; 4]>::try_from(payload)
                    .map_err(|_| RpcError::Codec("mux: bad window frame"))?;
                self.send_credit += u32::from_be_bytes(n) as u64;
                return Ok(());
            }
            MUX_RST => {
                self.shared
                    .fail(RpcError::Transport("stream: reset by peer"));
                self.in_done = true;
                self.out_done = true;
                return Ok(());
            }
            _ => {}
        }
        if self.in_done {
            return Ok(());
        }
        match ty {
            MUX_HEADERS if !self.leading_seen => {
                self.leading_seen = true;
                let meta = decode_header_list(payload)?;
                if meta.headers.iter().any(|(n, _)| n == "grpc-status") {
                    self.end_in(trailers_end(&meta));
                    return Ok(());
                }
                self.shared.set_leading(meta);
            }
            MUX_HEADERS | MUX_TRAILERS => {
                let meta = decode_header_list(payload)?;
                self.end_in(trailers_end(&meta));
                return Ok(());
            }
            MUX_DATA => self.on_data(payload)?,
            _ => {}
        }
        if end {
            let e = if self.client {
                Err(status(
                    StatusCode::Internal,
                    "stream ended without trailers",
                ))
            } else {
                Ok(Metadata::default())
            };
            self.end_in(e);
        }
        Ok(())
    }

    fn on_data(&mut self, payload: &[u8]) -> Result<(), RpcError> {
        let total = self.shared.in_total() + payload.len() as u64;
        if self.windowed && total > self.recv_limit {
            return Err(RpcError::Codec("mux: data beyond the granted window"));
        }
        if !self.windowed && total > self.recv_limit + UNWINDOWED_OVERFILL {
            self.overflowed();
            return Ok(());
        }
        if self.shared.push_in(payload).is_err() {
            self.overflowed();
        }
        Ok(())
    }

    pub(crate) fn overflowed(&mut self) {
        self.shared.fail(RpcError::Status(status(
            StatusCode::ResourceExhausted,
            "messages not read fast enough",
        )));
        self.in_done = true;
        self.out_done = true;
        self.reset_pending = true;
    }

    fn end_in(&mut self, end: Result<Metadata, Status>) {
        self.in_done = true;
        self.shared.end_in(end);
        if self.client && !self.out_done {
            self.shared.fail(RpcError::Transport("stream: call ended"));
        }
    }

    /// Produce this stream's outbound frames: window grants,
    /// DATA within `room` (the peer's credit on a windowed link)
    /// and the end of our direction. `true` when anything was
    /// produced.
    pub(crate) fn produce(&mut self, sid: u32, room: usize, out: &mut Vec<Vec<u8>>) -> bool {
        let before = out.len();
        if core::mem::take(&mut self.reset_pending) {
            out.push(encode_mux_frame(sid, MUX_RST, false, &[]));
            return true;
        }
        if self.client && !self.in_done && self.shared.abandoned() {
            out.push(encode_mux_frame(sid, MUX_RST, false, &[]));
            self.shared.fail(RpcError::Transport("stream: cancelled"));
            self.in_done = true;
            self.out_done = true;
            return true;
        }
        self.grant(sid, out);
        if self.client && self.in_done && !self.out_done {
            // the server answered: end our direction too
            let _ = self.shared.take_out(usize::MAX);
            out.push(encode_mux_frame(sid, MUX_DATA, true, &[]));
            self.out_done = true;
        } else if !self.out_done && self.shared.has_out() {
            self.send_data(sid, room, out);
        }
        out.len() > before
    }

    fn grant(&mut self, sid: u32, out: &mut Vec<Vec<u8>>) {
        if self.in_done {
            return;
        }
        let allowed = self.shared.in_allowed();
        if allowed <= self.recv_limit {
            return;
        }
        let blocked = self.shared.in_total() >= self.recv_limit;
        if !self.windowed {
            self.recv_limit = allowed;
            return;
        }
        if allowed - self.recv_limit < WINDOW / 2 && !blocked {
            return;
        }
        let n = (allowed - self.recv_limit).min(u32::MAX as u64);
        self.recv_limit += n;
        out.push(encode_mux_frame(
            sid,
            MUX_WINDOW,
            false,
            &(n as u32).to_be_bytes(),
        ));
    }

    fn send_data(&mut self, sid: u32, room: usize, out: &mut Vec<Vec<u8>>) {
        let room = if self.windowed {
            room.min(self.send_credit.min(usize::MAX as u64) as usize)
        } else {
            room
        };
        let mut room = room;
        loop {
            let (bytes, end) = self.shared.take_out(room.min(MAX_DATA_FRAME));
            if !bytes.is_empty() {
                self.headers_once(sid, out);
                self.send_credit = self.send_credit.saturating_sub(bytes.len() as u64);
                room -= bytes.len();
                out.push(encode_mux_frame(sid, MUX_DATA, false, &bytes));
            }
            if let Some(end) = end {
                self.send_end(sid, end, out);
                return;
            }
            if bytes.is_empty() || room == 0 {
                return;
            }
        }
    }

    fn headers_once(&mut self, sid: u32, out: &mut Vec<Vec<u8>>) {
        if !self.headers_sent {
            let h = encode_header_list(&encode_response_headers());
            out.push(encode_mux_frame(sid, MUX_HEADERS, false, &h));
            self.headers_sent = true;
        }
    }

    fn send_end(&mut self, sid: u32, end: OutEnd, out: &mut Vec<Vec<u8>>) {
        self.out_done = true;
        match end {
            OutEnd::Fin => out.push(encode_mux_frame(sid, MUX_DATA, true, &[])),
            OutEnd::Trailers(s, t) if self.headers_sent => {
                let tr = encode_header_list(&encode_trailers(&s, &t));
                out.push(encode_mux_frame(sid, MUX_TRAILERS, true, &tr));
            }
            OutEnd::Trailers(s, t) => {
                let mut h = encode_response_headers();
                h.headers.extend(encode_trailers(&s, &t).headers);
                out.push(encode_mux_frame(
                    sid,
                    MUX_HEADERS,
                    true,
                    &encode_header_list(&h),
                ));
                self.headers_sent = true;
            }
        }
    }
}
