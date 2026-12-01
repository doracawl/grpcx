// The ws-mux driver of a client StreamChannel: one thread owns
// the TCP (or TLS) stream, runs the upgrade offering per-stream
// windows, moves call frames, and parks until the socket is
// readable, a call wakes it, or a liveness timer is due.

use super::client::{Link, Liveness, StreamChannel};
use super::mux_calls::MuxCalls;
use crate::RpcError;
use crate::mux::{
    LinkLiveness, MUX_HEADERS, MUX_PING, MUX_PONG, RecvStream, WS_MUX_WINDOW_PROTOCOL,
    decode_mux_frame, encode_header_list, encode_mux_frame,
};
use crate::transport_common::DatagramTransport;
use crate::wsmux::{binary_frame, derive_ws_entropy, find_header_end};
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use grpcx_ws::{Handshake, Reassembler, ReassemblyOutput};

struct WsLink {
    in_buf: Vec<u8>,
    reasm: Reassembler,
    open: bool,
    key: alloc::string::String,
    mask: u64,
    next_sid: u32,
    calls: MuxCalls,
    liveness: LinkLiveness,
}

impl StreamChannel {
    /// Connect to a `grpcx/ws-mux` server at `addr` (TCP
    /// `"host:port"`). The upgrade offers per-stream windows; a
    /// server that does not take them still serves the calls,
    /// without per-stream flow control.
    ///
    /// # Errors
    /// The TCP connect failed.
    pub fn connect_ws_mux(
        addr: &str,
        authority: &str,
        liveness: Option<Liveness>,
    ) -> Result<Self, RpcError> {
        let stream = std::net::TcpStream::connect(addr)
            .map_err(|_| RpcError::Transport("tcp: connect failed"))?;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&stream);
        let t = crate::transport_common::TcpTransport::from_stream(stream)?;
        spawn_ws(addr, authority, liveness, t, fd)
    }
}

fn spawn_ws<T: DatagramTransport + Send + 'static>(
    addr: &str,
    authority: &str,
    liveness: Option<Liveness>,
    t: T,
    fd: std::os::fd::RawFd,
) -> Result<StreamChannel, RpcError> {
    let (key, mask) = derive_ws_entropy(addr);
    let mut lv = LinkLiveness::new();
    if let Some(l) = liveness {
        lv.configure(l.keepalive, l.idle_timeout);
    }
    let ws = WsLink {
        in_buf: Vec::new(),
        reasm: Reassembler::new(),
        open: false,
        key,
        mask,
        next_sid: 1,
        calls: MuxCalls::new(false),
        liveness: lv,
    };
    let host = addr.to_string();
    StreamChannel::spawn(authority, "grpcx-stream-ws", move |link| {
        grpcx_rt::block_on(drive(link, ws, t, fd, host));
    })
}

async fn drive<T: DatagramTransport>(
    link: Arc<Link>,
    mut ws: WsLink,
    mut t: T,
    fd: std::os::fd::RawFd,
    host: alloc::string::String,
) {
    let hs = Handshake {
        request_key: ws.key.clone(),
        subprotocols: alloc::vec![WS_MUX_WINDOW_PROTOCOL.to_string()],
        ..Handshake::default()
    };
    let req = grpcx_ws::perform_client_handshake_request(&host, "/grpcx-ws-mux", &hs);
    let err = match t.send(req.as_bytes()) {
        Err(e) => e,
        Ok(()) => loop {
            if link.stop.load(Ordering::Acquire) {
                break RpcError::Transport("stream: channel closed");
            }
            match ws.round(&link, &mut t) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => break e,
            }
            let either = grpcx_rt::race(grpcx_rt::readable(fd), link.wake.notified());
            match ws.liveness.next_wait() {
                Some(d) => {
                    let _ = grpcx_rt::timeout(d.max(core::time::Duration::from_millis(1)), either)
                        .await;
                }
                None => {
                    either.await;
                }
            }
            link.wakeups.fetch_add(1, Ordering::Relaxed);
        },
    };
    link.die(err.clone());
    ws.calls.fail_all(err);
}

impl WsLink {
    fn next_mask(&mut self) -> [u8; 4] {
        self.mask = self
            .mask
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.mask >> 32) as u32).to_be_bytes()
    }

    fn round<T: DatagramTransport>(&mut self, link: &Link, t: &mut T) -> Result<bool, RpcError> {
        let mut progressed = false;
        let mut out: Vec<Vec<u8>> = Vec::new();
        while let Some(chunk) = t.recv()? {
            progressed = true;
            self.liveness.on_inbound();
            self.in_buf.extend_from_slice(&chunk);
        }
        if !self.open {
            self.upgrade(link)?;
        }
        if self.open {
            self.drain(&mut out)?;
            for o in link.take_opens() {
                let sid = self.next_sid;
                self.next_sid += 2;
                let h = encode_header_list(&o.headers);
                out.push(encode_mux_frame(sid, MUX_HEADERS, false, &h));
                self.calls
                    .insert(sid, o.shared, true, RecvStream::default());
                progressed = true;
            }
            progressed |= self.calls.flush(&mut out);
        }
        if self.liveness.check(self.open, "ws-mux: link dead")? {
            out.push(encode_mux_frame(0, MUX_PING, false, &[]));
        }
        progressed |= !out.is_empty();
        for f in out {
            let mask = self.next_mask();
            t.send(&binary_frame(f, Some(mask)))?;
        }
        Ok(progressed)
    }

    fn upgrade(&mut self, link: &Link) -> Result<(), RpcError> {
        let Some(end) = find_header_end(&self.in_buf) else {
            return Ok(());
        };
        let head: Vec<u8> = self.in_buf.drain(..end).collect();
        let hs = grpcx_ws::parse_server_handshake_response(&head)
            .map_err(|_| RpcError::Transport("ws: bad upgrade response"))?;
        grpcx_ws::verify_accept_key(&self.key, &hs.accept_key)
            .map_err(|_| RpcError::Transport("ws: accept-key mismatch"))?;
        let windowed = hs.subprotocols.iter().any(|p| p == WS_MUX_WINDOW_PROTOCOL);
        self.calls = MuxCalls::new(windowed);
        self.open = true;
        link.ready.store(true, Ordering::Release);
        Ok(())
    }

    fn drain(&mut self, out: &mut Vec<Vec<u8>>) -> Result<(), RpcError> {
        loop {
            let (frame, used) = match grpcx_ws::decode_frame(&self.in_buf) {
                Ok(r) => r,
                Err(grpcx_ws::WsError::Truncated) => return Ok(()),
                Err(_) => return Err(RpcError::Transport("ws: bad frame")),
            };
            self.in_buf.drain(..used);
            let msg = match self.reasm.feed(frame) {
                Ok(ReassemblyOutput::Message(m)) => m.payload,
                Ok(_) => continue,
                Err(_) => return Err(RpcError::Transport("ws: protocol error")),
            };
            let (sid, ty, end, payload) = decode_mux_frame(&msg)?;
            match ty {
                MUX_PING => out.push(encode_mux_frame(0, MUX_PONG, false, payload)),
                MUX_PONG => {}
                _ => {
                    if let Some(r) = self.calls.route(sid, ty, end, payload) {
                        r?;
                    }
                }
            }
        }
    }
}
