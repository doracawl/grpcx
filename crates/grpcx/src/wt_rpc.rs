// gRPC over WebTransport: each call is one client-opened
// bidirectional stream carrying `grpcx/tcp-mux` records
// (`u32` big-endian length, then a mux frame) for mux stream
// 1 only. A call to a plain service is answered once the
// request has ended (END_STREAM); a call to a streaming
// service runs its handler while messages flow both ways,
// within the stream's QUIC flow control. A call ends when both
// sides finished, or when either side reset or stopped the
// stream.

use crate::mux::{MUX_HEADERS, decode_header_list, decode_mux_frame};
use crate::stream::wt::WtStreamCall;
use crate::tcpmux::TcpMuxServerConn;
use crate::transport_wt::{WtHandler, WtSessionIo, serve_wt_on};
use crate::{RpcError, Server, parse_request_headers};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::AtomicBool;
use grpcx_crypto::TlsConfig;

/// The path `listen_wt` serves; browsers connect to
/// `https://<host>:<port>/grpcx`.
pub const WT_RPC_PATH: &str = "/grpcx";

/// Largest first record read as request headers.
pub(crate) const MAX_HEADERS_RECORD: usize = 64 * 1024;

struct Batch {
    mux: TcpMuxServerConn,
    /// Response bytes not yet taken by the stream.
    out: Vec<u8>,
    answered: bool,
    fin_sent: bool,
    peer_fin: bool,
}

enum Call {
    /// Bytes until the first record (the request headers) is
    /// whole, which picks the kind of call.
    Opening(Vec<u8>),
    Batch(Batch),
    Stream(WtStreamCall),
}

pub(crate) struct RpcOverWt {
    server: Server,
    calls: BTreeMap<u64, Call>,
    buf: Vec<u8>,
}

impl Drop for RpcOverWt {
    fn drop(&mut self) {
        for c in self.calls.values_mut() {
            if let Call::Stream(s) = c {
                s.fail(RpcError::Transport("wt: session closed"));
            }
        }
    }
}

/// The service and method of a whole first record, if it is a
/// request HEADERS frame.
fn first_request(buf: &[u8]) -> Option<Option<(String, String, crate::Metadata)>> {
    let len = u32::from_be_bytes(buf.get(..4)?.try_into().ok()?) as usize;
    if len > MAX_HEADERS_RECORD {
        // not a request header section: the plain path answers it
        return Some(None);
    }
    let rec = buf.get(4..4 + len)?;
    let Ok((1, MUX_HEADERS, _, payload)) = decode_mux_frame(rec) else {
        return Some(None);
    };
    let meta = decode_header_list(payload).ok();
    Some(meta.and_then(|m| parse_request_headers(&m).ok()))
}

impl RpcOverWt {
    pub(crate) fn new(server: Server) -> Self {
        Self {
            server,
            calls: BTreeMap::new(),
            buf: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn calls_len(&self) -> usize {
        self.calls.len()
    }

    /// Pick the kind of an opening call once its first record is
    /// whole; the bytes so far go to it.
    fn open(&mut self, sid: u64, io: &mut WtSessionIo<'_>) -> Result<(), RpcError> {
        let Some(Call::Opening(raw)) = self.calls.get(&sid) else {
            return Ok(());
        };
        let Some(target) = first_request(raw) else {
            return Ok(());
        };
        let raw = match self.calls.remove(&sid) {
            Some(Call::Opening(raw)) => raw,
            _ => unreachable!("matched above"),
        };
        let started = target.zip(io.conn_ctx()).and_then(|((svc, m, md), cx)| {
            crate::stream::start_server_call(&self.server, cx, &svc, &m, &md)
        });
        let call = match started {
            Some(shared) => {
                io.note_call();
                let mut s = WtStreamCall::new(shared);
                s.feed(&raw, false)?;
                Call::Stream(s)
            }
            None => {
                let mut b = Batch {
                    mux: self.server.accept_tcp_mux(),
                    out: Vec::new(),
                    answered: false,
                    fin_sent: false,
                    peer_fin: false,
                };
                for chunk in b.mux.pump(Some(&raw))? {
                    b.out.extend_from_slice(&chunk);
                }
                Call::Batch(b)
            }
        };
        self.calls.insert(sid, call);
        Ok(())
    }

    /// Feed what arrived on `sid` and write what is ready.
    /// `Ok(true)` once the call is over.
    fn advance(&mut self, sid: u64, io: &mut WtSessionIo<'_>) -> Result<bool, RpcError> {
        if let Some(Call::Opening(raw)) = self.calls.get_mut(&sid) {
            let (_, fin) = io.read(sid, raw);
            if fin && first_request(raw).is_none() {
                return Ok(true); // ended before a whole request
            }
            self.open(sid, io)?;
        }
        match self.calls.get_mut(&sid).expect("caller walks live calls") {
            Call::Opening(_) => Ok(false),
            Call::Batch(b) => advance_batch(&self.server, b, &mut self.buf, sid, io),
            Call::Stream(s) => Ok(advance_stream(s, &mut self.buf, sid, io)),
        }
    }
}

fn advance_batch(
    server: &Server,
    call: &mut Batch,
    buf: &mut Vec<u8>,
    sid: u64,
    io: &mut WtSessionIo<'_>,
) -> Result<bool, RpcError> {
    buf.clear();
    let (_, fin) = io.read(sid, buf);
    call.peer_fin |= fin;
    if !call.answered {
        for chunk in call.mux.pump(Some(buf))? {
            call.out.extend_from_slice(&chunk);
        }
        if call.mux.dispatch(server)? > 0 {
            call.answered = true;
            io.note_call();
            for chunk in call.mux.pump(None)? {
                call.out.extend_from_slice(&chunk);
            }
        }
    }
    if !call.fin_sent {
        let fin = call.answered;
        match io.write(sid, &call.out, fin) {
            Ok(n) => {
                call.out.drain(..n);
                call.fin_sent = fin && call.out.is_empty();
            }
            // the client stopped reading: nothing more to send
            Err(_) => call.fin_sent = true,
        }
    }
    Ok(call.fin_sent && call.peer_fin)
}

fn advance_stream(
    call: &mut WtStreamCall,
    buf: &mut Vec<u8>,
    sid: u64,
    io: &mut WtSessionIo<'_>,
) -> bool {
    if call.wants_input() {
        buf.clear();
        let (n, fin) = io.read(sid, buf);
        if (n > 0 || fin) && call.feed(buf, fin).is_err() {
            call.fail(RpcError::Transport("wt: bad record"));
            return true;
        }
    }
    let (bytes, fin) = call.produce(io.send_capacity(sid));
    if (!bytes.is_empty() || fin) && io.write(sid, &bytes, fin).is_err() {
        // the client stopped reading
        call.fail(RpcError::Transport("wt: stream stopped"));
        return true;
    }
    call.done()
}

impl WtHandler for RpcOverWt {
    fn poll(&mut self, io: &mut WtSessionIo<'_>) -> Result<(), RpcError> {
        while let Some(sid) = io.accept_bi() {
            self.calls.insert(sid, Call::Opening(Vec::new()));
        }
        // after accepting: a stream reset in the same round is
        // in `calls` by now; the session already released it
        for sid in io.take_resets() {
            if let Some(Call::Stream(mut s)) = self.calls.remove(&sid) {
                s.fail(RpcError::Transport("wt: stream reset"));
            }
        }
        let sids: Vec<u64> = self.calls.keys().copied().collect();
        for sid in sids {
            if self.advance(sid, io)? {
                self.calls.remove(&sid);
                io.close(sid);
            }
        }
        Ok(())
    }
}

impl Server {
    /// Bind `addr` (UDP) and serve registered services to
    /// WebTransport clients at [`WT_RPC_PATH`] until `stop`
    /// flips true.
    pub fn listen_wt_until(
        &self,
        addr: &str,
        tls: &TlsConfig,
        stop: &AtomicBool,
    ) -> Result<(), RpcError> {
        let socket = crate::quic_router::bind_udp(addr)?;
        self.listen_wt_on_until(socket, tls, stop)
    }

    /// Serve WebTransport RPCs on an already-bound UDP socket until
    /// `stop` flips true.
    ///
    /// # Errors
    /// The socket could not be configured or its receive loop failed.
    pub fn listen_wt_on_until(
        &self,
        socket: std::net::UdpSocket,
        tls: &TlsConfig,
        stop: &AtomicBool,
    ) -> Result<(), RpcError> {
        serve_wt_on(self, socket, tls, WT_RPC_PATH, stop, || {
            RpcOverWt::new(self.clone())
        })
    }

    /// [`listen_wt_until`](Self::listen_wt_until) without a
    /// stop flag — serves forever.
    pub fn listen_wt(&self, addr: &str, tls: &TlsConfig) -> Result<(), RpcError> {
        let stop = AtomicBool::new(false);
        self.listen_wt_until(addr, tls, &stop)
    }
}
