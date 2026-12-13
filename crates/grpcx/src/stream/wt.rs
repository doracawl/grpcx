// A streaming call on one WebTransport stream: `grpcx/tcp-mux`
// records for mux stream 1 (the browser call shape). QUIC's
// stream flow control is the window: bytes are read off the
// stream only while the call has room, and written only while
// the stream's send buffer has room.

use super::call::Shared;
use super::mux::MuxCall;
use crate::RpcError;
use crate::mux::{MUX_DATA, MUX_HEADERS, decode_mux_frame};
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Room past the call's largest message for the mux framing of
/// a record.
const RECORD_FRAMING: usize = 64;

pub(crate) struct WtStreamCall {
    call: MuxCall,
    buf: Vec<u8>,
    peer_fin: bool,
    fin_sent: bool,
    /// On the server the dispatch path already read the request headers.
    skip_request_headers: bool,
}

impl WtStreamCall {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        let client = shared.client;
        WtStreamCall {
            call: MuxCall::new(shared, client, false),
            buf: Vec::new(),
            peer_fin: false,
            fin_sent: false,
            skip_request_headers: !client,
        }
    }

    /// Room for more stream bytes.
    pub(crate) fn wants_input(&self) -> bool {
        !self.peer_fin && (self.call.in_done || self.call.shared.in_room() > 0)
    }

    /// Bytes read off the stream (and whether it ended). A record
    /// declaring more than the call's largest message fails the
    /// stream before it is buffered.
    pub(crate) fn feed(&mut self, bytes: &[u8], fin: bool) -> Result<(), RpcError> {
        let max_record = self.call.shared.max_message() + RECORD_FRAMING;
        self.buf.extend_from_slice(bytes);
        let mut used = 0;
        while self.buf.len() - used >= 4 {
            let h = &self.buf[used..used + 4];
            let len = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) as usize;
            if len > max_record {
                return Err(RpcError::Transport("tcp-mux: record exceeds size cap"));
            }
            if self.buf.len() - used < 4 + len {
                break;
            }
            let rec = &self.buf[used + 4..used + 4 + len];
            let (sid, ty, end, payload) = decode_mux_frame(rec)?;
            if sid == 1 && ty == MUX_HEADERS && self.skip_request_headers {
                self.skip_request_headers = false;
                if end {
                    self.call.on_frame(MUX_DATA, true, &[])?;
                }
            } else if sid == 1 {
                self.call.on_frame(ty, end, payload)?;
            }
            used += 4 + len;
        }
        self.buf.drain(..used);
        if fin && !self.peer_fin {
            self.peer_fin = true;
            // a bare FIN goes through the mux end-of-stream rules
            self.call.on_frame(MUX_DATA, true, &[])?;
        }
        Ok(())
    }

    /// Records to write within `room` bytes of send buffer, and
    /// whether the stream should be finished after them.
    pub(crate) fn produce(&mut self, room: usize) -> (Vec<u8>, bool) {
        let mut frames = Vec::new();
        self.call.produce(1, room, &mut frames);
        let mut out = Vec::new();
        for f in frames {
            append_record(&mut out, &f);
        }
        let fin = self.call.out_done && !self.fin_sent;
        self.fin_sent |= fin;
        (out, fin)
    }

    /// Both directions are over.
    pub(crate) fn done(&self) -> bool {
        self.fin_sent && (self.peer_fin || self.call.in_done)
    }

    pub(crate) fn fail(&mut self, err: RpcError) {
        self.call.shared.fail(err);
        self.call.in_done = true;
        self.call.out_done = true;
        self.fin_sent = true;
        self.peer_fin = true;
    }
}

pub(crate) fn append_record(out: &mut Vec<u8>, frame: &[u8]) {
    out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    out.extend_from_slice(frame);
}
