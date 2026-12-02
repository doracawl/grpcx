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
use grpcx_io::Interest;
use grpcx_ws::{Handshake, Reassembler, ReassemblyOutput};

/// Socket reads one round decodes before it looks at the calls.
const READS_PER_ROUND: usize = 16;
/// Bytes queued for the socket past which calls stop producing.
const SEND_HIGH: usize = 1 << 20;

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

    /// [`connect_ws_mux`](Self::connect_ws_mux) to an address the
    /// caller resolved, so what it checked is what it dials;
    /// `host` is the upgrade's `Host`.
    ///
    /// # Errors
    /// The TCP connect failed.
    pub fn connect_ws_mux_at(
        addr: std::net::SocketAddr,
        host: &str,
        authority: &str,
        liveness: Option<Liveness>,
    ) -> Result<Self, RpcError> {
        let stream = std::net::TcpStream::connect(addr)
            .map_err(|_| RpcError::Transport("tcp: connect failed"))?;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&stream);
        let t = crate::transport_common::TcpTransport::from_stream(stream)?;
        spawn_ws(host, authority, liveness, t, fd)
    }

    /// [`connect_ws_mux_at`](Self::connect_ws_mux_at) over TLS 1.3:
    /// the server's certificate must verify for `server_name`
    /// against the roots of `tls` (the system's, or one pinned
    /// certificate). ALPN is `http/1.1`, which the upgrade rides;
    /// `Host` is `server_name`, with the port unless it is 443.
    ///
    /// # Errors
    /// The TCP connect failed, or `server_name` is not a valid
    /// name. A certificate that does not verify fails the
    /// channel once the handshake has run.
    #[cfg(feature = "transport-ws-mux-tls")]
    pub fn connect_ws_mux_tls(
        addr: std::net::SocketAddr,
        tls: &grpcx_crypto::TlsConfig,
        server_name: &str,
        authority: &str,
        liveness: Option<Liveness>,
    ) -> Result<Self, RpcError> {
        let stream = std::net::TcpStream::connect(addr)
            .map_err(|_| RpcError::Transport("tcp: connect failed"))?;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&stream);
        let mut tls = tls.clone();
        tls.set_alpn(&[b"http/1.1"]);
        let t = crate::TlsTransport::client_over(stream, &tls, server_name)?;
        let host = match addr.port() {
            443 => server_name.to_string(),
            p => alloc::format!("{server_name}:{p}"),
        };
        spawn_ws(&host, authority, liveness, t, fd)
    }
}

fn spawn_ws<T: DatagramTransport + Send + 'static>(
    host: &str,
    authority: &str,
    liveness: Option<Liveness>,
    t: T,
    fd: std::os::fd::RawFd,
) -> Result<StreamChannel, RpcError> {
    let (key, mask) = derive_ws_entropy(host);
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
    let host = host.to_string();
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
            let backlog = match ws.round(&link, &mut t) {
                Ok((true, _)) => continue,
                Ok((false, backlog)) => backlog,
                Err(e) => break e,
            };
            let interest = if backlog > 0 {
                Interest::READABLE.add(Interest::WRITABLE)
            } else {
                Interest::READABLE
            };
            let either = grpcx_rt::race(grpcx_rt::ready(fd, interest), link.wake.notified());
            match ws.liveness.next_wait(ws.open) {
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

    /// Read, decode and send as far as the socket allows.
    /// Inbound bytes are decoded chunk by chunk, so the link holds
    /// at most one partial frame past a chunk; call data is
    /// produced only while the send backlog is below
    /// [`SEND_HIGH`]. Returns whether anything moved, and the
    /// bytes still queued for the socket.
    fn round<T: DatagramTransport>(
        &mut self,
        link: &Link,
        t: &mut T,
    ) -> Result<(bool, usize), RpcError> {
        let before = t.flush()?;
        let mut progressed = false;
        let mut out: Vec<Vec<u8>> = Vec::new();
        for _ in 0..READS_PER_ROUND {
            let Some(chunk) = t.recv()? else { break };
            progressed = true;
            self.liveness.on_inbound();
            self.in_buf.extend_from_slice(&chunk);
            if !self.open {
                self.upgrade(link)?;
            }
            if self.open {
                self.drain(&mut out)?;
            }
        }
        if self.open {
            for o in link.take_opens() {
                let sid = self.next_sid;
                self.next_sid += 2;
                let h = encode_header_list(&o.headers);
                out.push(encode_mux_frame(sid, MUX_HEADERS, false, &h));
                self.calls
                    .insert(sid, o.shared, true, RecvStream::default());
                progressed = true;
            }
            if before < SEND_HIGH {
                progressed |= self.calls.flush(&mut out, &mut (SEND_HIGH - before));
            }
        }
        if self.liveness.check(self.open, "ws-mux: link dead")? {
            out.push(encode_mux_frame(0, MUX_PING, false, &[]));
        }
        progressed |= !out.is_empty();
        for f in out {
            let mask = self.next_mask();
            t.send_queued(&binary_frame(f, Some(mask)))?;
        }
        let backlog = t.flush()?;
        Ok((progressed || backlog < before, backlog))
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    /// Chunks a peer sent, handed out one per read.
    struct Chunks(VecDeque<Vec<u8>>);

    impl DatagramTransport for Chunks {
        fn send(&mut self, _: &[u8]) -> Result<(), RpcError> {
            Ok(())
        }
        fn recv(&mut self) -> Result<Option<Vec<u8>>, RpcError> {
            Ok(self.0.pop_front())
        }
    }

    /// A burst far larger than a round is decoded as it is read:
    /// the link never buffers more than a few chunks of it.
    #[test]
    fn a_burst_is_decoded_as_it_is_read() {
        let pong = binary_frame(encode_mux_frame(0, MUX_PONG, false, &[9; 1000]), None);
        let chunk: Vec<u8> = (0..64).flat_map(|_| pong.iter().copied()).collect();
        let mut t = Chunks((0..200).map(|_| chunk.clone()).collect());
        let (key, mask) = derive_ws_entropy("test");
        let mut ws = WsLink {
            in_buf: Vec::new(),
            reasm: Reassembler::new(),
            open: true,
            key,
            mask,
            next_sid: 1,
            calls: MuxCalls::new(true),
            liveness: LinkLiveness::new(),
        };
        let link = Link::new();
        let mut peak = 0;
        while !t.0.is_empty() {
            ws.round(&link, &mut t).unwrap();
            peak = peak.max(ws.in_buf.capacity());
        }
        assert!(peak <= 4 * chunk.len(), "buffered {peak} bytes");
    }
}
