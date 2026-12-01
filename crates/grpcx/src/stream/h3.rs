// Streaming calls on h3 request streams, both sides. Inbound
// bytes leave the H/3 body only while the call has room, and
// the body is capped, so an application that stops reading
// leaves the bytes in QUIC and its credit stops the peer.
// Outbound bytes go down only while the stream's send buffer
// has room.

use super::call::{OutEnd, Shared};
use crate::transport_h3::{from_h3_headers, map_h3, to_h3_headers};
use crate::{
    Metadata, RpcError, Status, StatusCode, encode_response_headers, encode_trailers,
    parse_trailers,
};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use grpcx_h3::{Connection as H3Connection, RequestStream};

/// Body bytes H/3 holds for a call before it stops reading QUIC.
pub(crate) const BODY_CAP: usize = 64 * 1024;

pub(crate) struct H3Call {
    rs: RequestStream,
    shared: Arc<Shared>,
    client: bool,
    headers_seen: bool,
    headers_sent: bool,
    in_done: bool,
    out_done: bool,
}

impl H3Call {
    pub(crate) fn new(rs: RequestStream, shared: Arc<Shared>, client: bool) -> Self {
        H3Call {
            rs,
            shared,
            client,
            // a server reads the request headers before the call starts
            headers_seen: !client,
            headers_sent: client,
            in_done: false,
            out_done: false,
        }
    }
}

fn status(code: StatusCode, msg: &str) -> Status {
    Status {
        code,
        message: msg.into(),
    }
}

/// Move bytes for every call; finished calls release their
/// stream. `Ok(true)` when anything moved.
pub(crate) fn service(
    conn: &mut H3Connection,
    calls: &mut BTreeMap<u64, H3Call>,
) -> Result<bool, RpcError> {
    let mut progressed = false;
    let mut ended = Vec::new();
    for (sid, c) in calls.iter_mut() {
        match step(conn, c) {
            Ok(p) => progressed |= p,
            Err(()) => {
                // the stream was reset under us
                c.shared.fail(RpcError::Transport("h3: stream reset"));
                c.in_done = true;
                c.out_done = true;
            }
        }
        if c.client && !c.in_done && c.shared.abandoned() {
            conn.cancel_request(&c.rs);
            c.shared.fail(RpcError::Transport("stream: cancelled"));
            ended.push(*sid);
            continue;
        }
        if c.in_done && c.out_done {
            conn.close_request(&c.rs);
            ended.push(*sid);
        }
    }
    for sid in ended {
        calls.remove(&sid);
    }
    Ok(progressed)
}

/// `Err(())` when the stream no longer exists (reset).
fn step(conn: &mut H3Connection, c: &mut H3Call) -> Result<bool, ()> {
    if !conn.request_exists(&c.rs) {
        return Err(());
    }
    let mut progressed = false;
    if !c.in_done {
        progressed |= step_in(conn, c)?;
    }
    if !c.out_done {
        progressed |= step_out(conn, c).map_err(|_| ())?;
    }
    Ok(progressed)
}

fn step_in(conn: &mut H3Connection, c: &mut H3Call) -> Result<bool, ()> {
    if !c.headers_seen {
        let Some(h) = conn.read_headers(&c.rs).map_err(|_| ())? else {
            return Ok(false);
        };
        c.headers_seen = true;
        let Ok(meta) = from_h3_headers(&h) else {
            return end_with(c, Err(status(StatusCode::Internal, "bad response headers")));
        };
        if meta.headers.iter().any(|(n, _)| n == "grpc-status") {
            // trailers-only response
            return end_with(c, trailers_end(&meta));
        }
        c.shared.set_leading(meta);
    }
    let mut progressed = false;
    if c.shared.in_room() > 0 {
        let mut read = Ok((0, false));
        let pushed = c.shared.fill_in(|buf| {
            let start = buf.len();
            read = conn.read_data(&c.rs, buf);
            buf.len() - start
        });
        let (n, _) = read.map_err(|_| ())?;
        if n > 0 {
            progressed = true;
        }
        if pushed.is_err() {
            conn.cancel_request(&c.rs);
            c.in_done = true;
            c.out_done = true;
            return Ok(true);
        }
    }
    let (left, fin) = conn.data_buffer_status(&c.rs);
    if c.client && conn.received_trailers_ready(&c.rs) && left == 0 {
        let t = conn.read_trailers(&c.rs).map_err(|_| ())?.ok_or(())?;
        let end = match from_h3_headers(&t) {
            Ok(m) => trailers_end(&m),
            Err(_) => Err(status(StatusCode::Internal, "bad trailers")),
        };
        return end_with(c, end);
    }
    if fin && left == 0 {
        let end = if c.client {
            Err(status(
                StatusCode::Internal,
                "stream ended without trailers",
            ))
        } else {
            Ok(Metadata::default())
        };
        return end_with(c, end);
    }
    Ok(progressed)
}

fn trailers_end(meta: &Metadata) -> Result<Metadata, Status> {
    match parse_trailers(meta) {
        Ok((s, t)) if s.code == StatusCode::Ok => Ok(t),
        Ok((s, _)) => Err(s),
        Err(_) => Err(status(StatusCode::Internal, "malformed trailers")),
    }
}

fn end_with(c: &mut H3Call, end: Result<Metadata, Status>) -> Result<bool, ()> {
    c.in_done = true;
    c.shared.end_in(end);
    if c.client && !c.out_done {
        // the reply is complete: further sends have nowhere to go
        c.shared.fail(RpcError::Transport("stream: call ended"));
    }
    Ok(true)
}

fn step_out(conn: &mut H3Connection, c: &mut H3Call) -> Result<bool, RpcError> {
    if c.client && c.in_done {
        // the server answered; finish our side so the stream closes
        let _ = c.shared.take_out(usize::MAX);
        conn.finish(&c.rs).map_err(map_h3)?;
        c.out_done = true;
        return Ok(true);
    }
    if !c.shared.has_out() {
        return Ok(false);
    }
    let room = conn.request_send_capacity(&c.rs);
    let rs = c.rs;
    let mut headers_sent = c.headers_sent;
    let mut failed = None;
    let (n, end) = c.shared.take_out_with(room, |chunk| {
        if failed.is_some() {
            return;
        }
        let r = if headers_sent {
            Ok(())
        } else {
            headers_sent = true;
            conn.write_headers(&rs, &to_h3_headers(&encode_response_headers()))
        };
        if let Err(e) = r.and_then(|()| conn.write_data(&rs, chunk).map(|_| ())) {
            failed = Some(e);
        }
    });
    c.headers_sent = headers_sent;
    if let Some(e) = failed {
        return Err(map_h3(e));
    }
    if n == 0 && end.is_none() {
        return Ok(false);
    }
    match end {
        None => {}
        Some(OutEnd::Fin) => {
            conn.finish(&c.rs).map_err(map_h3)?;
            c.out_done = true;
        }
        Some(OutEnd::Trailers(s, t)) => {
            if c.headers_sent {
                let tr = encode_trailers(&s, &t);
                conn.write_headers(&c.rs, &to_h3_headers(&tr))
                    .map_err(map_h3)?;
            } else {
                let mut hdrs = encode_response_headers();
                hdrs.headers.extend(encode_trailers(&s, &t).headers);
                conn.write_headers(&c.rs, &to_h3_headers(&hdrs))
                    .map_err(map_h3)?;
                c.headers_sent = true;
            }
            conn.finish(&c.rs).map_err(map_h3)?;
            c.out_done = true;
        }
    }
    Ok(true)
}

/// Fail every call: the connection is gone.
pub(crate) fn fail_all(calls: &mut BTreeMap<u64, H3Call>, err: RpcError) {
    for c in core::mem::take(calls).into_values() {
        c.shared.fail(err.clone());
    }
}
