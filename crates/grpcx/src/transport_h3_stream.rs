// Client-side streaming calls over `grpcx/h3` and the
// blocking call facades the shared `call_*` entry points
// dispatch to.

use crate::transport_common::{DatagramTransport, drive_once};
use crate::transport_h3::{UnaryCall, from_h3_headers, map_h3, to_h3_headers, write_message_frame};
use crate::{
    Metadata, Method, RpcError, StatusCode, encode_request_headers, parse_trailers,
    try_decode_frame,
};
use alloc::vec::Vec;
// ============================================================
// Client-side streaming calls (v0.4).
// ============================================================

/// One event from a server-streaming response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    /// One response message arrived.
    Message(Vec<u8>),
    /// The stream completed with `grpc-status: 0`; carries
    /// the trailing metadata.
    Complete(Metadata),
}

/// In-flight server-streaming call — created by
/// [`Channel::begin_server_streaming`], advanced by
/// [`Channel::poll_stream_message`].
///
/// [`Channel::begin_server_streaming`]: crate::Channel::begin_server_streaming
/// [`Channel::poll_stream_message`]: crate::Channel::poll_stream_message
pub struct ServerStreamingCall {
    stream: grpcx_h3::RequestStream,
    leading: Option<Metadata>,
    buf: Vec<u8>,
    pos: usize,
}

/// In-flight client-streaming call: send many messages,
/// then [`Channel::finish_sending`] and poll for the
/// single response — which is exactly the unary
/// wait-for-one-response shape, so the state is shared.
///
/// [`Channel::finish_sending`]: crate::Channel::finish_sending
pub type ClientStreamingCall = UnaryCall;

impl crate::Channel {
    /// Start a server-streaming call: one request message
    /// out (FIN), a stream of responses back. Drive with
    /// [`poll_stream_message`](Self::poll_stream_message)
    /// between [`pump`](Self::pump) cycles.
    pub fn begin_server_streaming(
        &mut self,
        method: &Method,
        metadata: &Metadata,
        request: &[u8],
    ) -> Result<ServerStreamingCall, RpcError> {
        let call = self.begin_unary(method, metadata, request)?;
        Ok(ServerStreamingCall {
            stream: call.stream,
            leading: None,
            buf: Vec::new(),
            pos: 0,
        })
    }

    /// Advance a server-streaming call. `Ok(None)` = still
    /// pending; `Ok(Some(StreamEvent::Message(m)))` = one
    /// response message; `Ok(Some(StreamEvent::Complete))`
    /// = the peer closed the stream with `grpc-status: 0`.
    /// RPC failures surface as [`RpcError::Status`].
    pub fn poll_stream_message(
        &mut self,
        call: &mut ServerStreamingCall,
    ) -> Result<Option<StreamEvent>, RpcError> {
        let inner = self.h3_inner()?;

        if call.leading.is_none() {
            let Some(hdrs) = inner.conn.read_headers(&call.stream).map_err(map_h3)? else {
                return Ok(None);
            };
            let meta = from_h3_headers(&hdrs)?;
            // Trailers-only response (error fast path /
            // empty-stream completion).
            if meta.headers.iter().any(|(n, _)| n == "grpc-status") {
                let (status, trailing) = parse_trailers(&meta)?;
                inner.conn.close_request(&call.stream);
                return if status.code == StatusCode::Ok {
                    Ok(Some(StreamEvent::Complete(trailing)))
                } else {
                    Err(RpcError::Status(status))
                };
            }
            let ok_status = meta
                .headers
                .iter()
                .any(|(n, v)| n == ":status" && v == b"200");
            if !ok_status {
                return Err(RpcError::Transport("h3: non-200 response"));
            }
            call.leading = Some(meta);
        }

        // Accumulate body bytes, then yield the next
        // complete frame if one is buffered.
        let _ = inner
            .conn
            .read_data(&call.stream, &mut call.buf)
            .map_err(map_h3)?;
        if let Some((frame, consumed)) = try_decode_frame(&call.buf[call.pos..])? {
            call.pos += consumed;
            if frame.compressed {
                return Err(RpcError::Codec("unexpected compressed response"));
            }
            return Ok(Some(StreamEvent::Message(frame.payload)));
        }

        if !inner.conn.received_trailers_ready(&call.stream) {
            return Ok(None);
        }
        let trailers = inner
            .conn
            .read_trailers(&call.stream)
            .map_err(map_h3)?
            .expect("ready implies Some");
        let (status, trailing) = parse_trailers(&from_h3_headers(&trailers)?)?;
        inner.conn.close_request(&call.stream);
        if status.code != StatusCode::Ok {
            return Err(RpcError::Status(status));
        }
        if call.pos != call.buf.len() {
            return Err(RpcError::Codec("truncated trailing frame in stream"));
        }
        Ok(Some(StreamEvent::Complete(trailing)))
    }

    /// Start a client-streaming call: request HEADERS go
    /// out, the stream stays open for
    /// [`send_stream_message`](Self::send_stream_message)
    /// until [`finish_sending`](Self::finish_sending).
    pub fn begin_client_streaming(
        &mut self,
        method: &Method,
        metadata: &Metadata,
    ) -> Result<ClientStreamingCall, RpcError> {
        let inner = self.h3_inner()?;
        let authority = inner.authority.clone();
        let hdrs = encode_request_headers(&method.service, &method.method, &authority, metadata);
        let stream = inner
            .conn
            .send_request(&to_h3_headers(&hdrs))
            .map_err(map_h3)?;
        Ok(UnaryCall {
            stream,
            leading: None,
            body: Vec::new(),
        })
    }

    /// Send one request message on an open
    /// client-streaming call.
    pub fn send_stream_message(
        &mut self,
        call: &ClientStreamingCall,
        message: &[u8],
    ) -> Result<(), RpcError> {
        let stream = call.stream;
        self.send_message_on(&stream, message)
    }

    /// Close the request direction of a client-streaming
    /// call. The single response is then collected with
    /// [`poll_unary`](Self::poll_unary).
    pub fn finish_sending(&mut self, call: &ClientStreamingCall) -> Result<(), RpcError> {
        self.h3_inner()?.conn.finish(&call.stream).map_err(map_h3)
    }

    /// Start a bidirectional-streaming call: request
    /// HEADERS go out and the stream stays open in both
    /// directions. Send with
    /// [`send_bidi_message`](Self::send_bidi_message) /
    /// [`finish_bidi_sending`](Self::finish_bidi_sending);
    /// receive with
    /// [`poll_stream_message`](Self::poll_stream_message)
    /// (a [`BidiCall`] IS a [`ServerStreamingCall`] on the
    /// receive side).
    pub fn begin_bidi(
        &mut self,
        method: &Method,
        metadata: &Metadata,
    ) -> Result<BidiCall, RpcError> {
        let inner = self.h3_inner()?;
        let authority = inner.authority.clone();
        let hdrs = encode_request_headers(&method.service, &method.method, &authority, metadata);
        let stream = inner
            .conn
            .send_request(&to_h3_headers(&hdrs))
            .map_err(map_h3)?;
        Ok(ServerStreamingCall {
            stream,
            leading: None,
            buf: Vec::new(),
            pos: 0,
        })
    }

    /// Send one request message on an open bidi call.
    pub fn send_bidi_message(&mut self, call: &BidiCall, message: &[u8]) -> Result<(), RpcError> {
        let stream = call.stream;
        self.send_message_on(&stream, message)
    }

    /// Close the request direction of a bidi call;
    /// responses keep flowing via
    /// [`poll_stream_message`](Self::poll_stream_message).
    pub fn finish_bidi_sending(&mut self, call: &BidiCall) -> Result<(), RpcError> {
        self.h3_inner()?.conn.finish(&call.stream).map_err(map_h3)
    }

    /// Shared frame-and-send for the streaming send paths.
    fn send_message_on(
        &mut self,
        stream: &grpcx_h3::RequestStream,
        message: &[u8],
    ) -> Result<(), RpcError> {
        let inner = self.h3_inner()?;
        write_message_frame(&mut inner.conn, stream, message)
    }
}

/// In-flight bidirectional-streaming call — the receive
/// side is exactly the server-streaming shape, so the
/// state is shared. Created by
/// [`Channel::begin_bidi`](crate::Channel::begin_bidi).
pub type BidiCall = ServerStreamingCall;

impl crate::Channel {
    /// Eager cancel (0.22): abandon an in-flight h3 call —
    /// QUIC RESET_STREAM + STOP_SENDING queued; flushed by
    /// the caller's next pump.
    pub(crate) fn cancel_h3_call(&mut self, rs: &grpcx_h3::RequestStream) {
        if let Some(inner) = self.h3.as_mut() {
            inner.conn.cancel_request(rs);
        }
    }
}

/// Deadline trip with an in-flight call: cancel the stream
/// on the wire (best effort — one pump flushes the
/// RESET_STREAM/STOP_SENDING pair, errors ignored: the
/// verdict must come back regardless), then surface the
/// DEADLINE_EXCEEDED error.
fn deadline_check_cancelling(
    deadline: &crate::transport_common::CallDeadline,
    channel: &mut crate::Channel,
    transport: &mut dyn DatagramTransport,
    rs: &grpcx_h3::RequestStream,
) -> Result<(), RpcError> {
    let Err(e) = deadline.check() else {
        return Ok(());
    };
    channel.cancel_h3_call(rs);
    if let Ok(outs) = channel.pump(None) {
        for out in outs {
            let _ = transport.send(&out);
        }
    }
    Err(e)
}

/// The H/3 arm of the blocking unary facade — see
/// [`call_unary`](crate::call_unary) for the dispatching
/// entry point.
pub(crate) fn call_unary_h3(
    channel: &mut crate::Channel,
    transport: &mut dyn DatagramTransport,
    method: &Method,
    metadata: &Metadata,
    request: &[u8],
) -> Result<(Vec<u8>, Metadata), RpcError> {
    // Drive the handshake first so begin_unary opens its
    // stream on a ready session. The caller's deadline
    // covers establishment too (gRPC semantics).
    let deadline = crate::transport_common::CallDeadline::from_metadata(metadata);
    let mut idle = 0u32;
    while !channel.is_ready() {
        deadline.check()?;
        idle = drive_once(channel, transport, idle)?;
    }
    let mut call = channel.begin_unary(method, metadata, request)?;
    let mut idle = 0u32;
    loop {
        deadline_check_cancelling(&deadline, channel, transport, &call.stream)?;
        if let Some(done) = channel.poll_unary(&mut call)? {
            return Ok(done);
        }
        idle = drive_once(channel, transport, idle)?;
    }
}

/// Server-streaming RPC, blocking: one request out, every
/// response message collected until the stream completes.
pub(crate) fn call_server_streaming_h3(
    channel: &mut crate::Channel,
    transport: &mut dyn DatagramTransport,
    method: &Method,
    metadata: &Metadata,
    request: &[u8],
) -> Result<(Vec<Vec<u8>>, Metadata), RpcError> {
    let deadline = crate::transport_common::CallDeadline::from_metadata(metadata);
    let mut idle = 0u32;
    while !channel.is_ready() {
        deadline.check()?;
        idle = drive_once(channel, transport, idle)?;
    }
    let mut call = channel.begin_server_streaming(method, metadata, request)?;
    let mut out = Vec::new();
    let mut idle = 0u32;
    loop {
        deadline_check_cancelling(&deadline, channel, transport, &call.stream)?;
        match channel.poll_stream_message(&mut call)? {
            Some(StreamEvent::Message(m)) => {
                out.push(m);
                idle = 0;
            }
            Some(StreamEvent::Complete(trailing)) => return Ok((out, trailing)),
            None => idle = drive_once(channel, transport, idle)?,
        }
    }
}

/// Client-streaming RPC, blocking: every request message
/// out, then the single response.
pub(crate) fn call_client_streaming_h3(
    channel: &mut crate::Channel,
    transport: &mut dyn DatagramTransport,
    method: &Method,
    metadata: &Metadata,
    requests: &[&[u8]],
) -> Result<(Vec<u8>, Metadata), RpcError> {
    let deadline = crate::transport_common::CallDeadline::from_metadata(metadata);
    let mut idle = 0u32;
    while !channel.is_ready() {
        deadline.check()?;
        idle = drive_once(channel, transport, idle)?;
    }
    let mut call = channel.begin_client_streaming(method, metadata)?;
    for r in requests {
        channel.send_stream_message(&call, r)?;
    }
    channel.finish_sending(&call)?;
    let mut idle = 0u32;
    loop {
        deadline_check_cancelling(&deadline, channel, transport, &call.stream)?;
        if let Some(done) = channel.poll_unary(&mut call)? {
            return Ok(done);
        }
        idle = drive_once(channel, transport, idle)?;
    }
}

/// Bidirectional-streaming RPC, blocking batch shape:
/// every request out, every response collected.
pub(crate) fn call_bidi_h3(
    channel: &mut crate::Channel,
    transport: &mut dyn DatagramTransport,
    method: &Method,
    metadata: &Metadata,
    requests: &[&[u8]],
) -> Result<(Vec<Vec<u8>>, Metadata), RpcError> {
    let deadline = crate::transport_common::CallDeadline::from_metadata(metadata);
    let mut idle = 0u32;
    while !channel.is_ready() {
        deadline.check()?;
        idle = drive_once(channel, transport, idle)?;
    }
    let call = channel.begin_bidi(method, metadata)?;
    for r in requests {
        channel.send_bidi_message(&call, r)?;
    }
    channel.finish_bidi_sending(&call)?;
    let mut call = call;
    let mut out = Vec::new();
    let mut idle = 0u32;
    loop {
        deadline_check_cancelling(&deadline, channel, transport, &call.stream)?;
        match channel.poll_stream_message(&mut call)? {
            Some(StreamEvent::Message(m)) => {
                out.push(m);
                idle = 0;
            }
            Some(StreamEvent::Complete(trailing)) => return Ok((out, trailing)),
            None => idle = drive_once(channel, transport, idle)?,
        }
    }
}
