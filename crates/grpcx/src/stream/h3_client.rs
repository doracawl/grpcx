// The h3 driver of a client StreamChannel: one thread owns the
// UDP socket and the QUIC connection, opens queued calls once
// the handshake is done, moves call bytes, and parks until a
// datagram, a call's wake, or the next QUIC timer.

use super::client::{Link, Liveness, StreamChannel};
use super::h3::{BODY_CAP, H3Call, fail_all, service};
use crate::transport_h3::{map_h3, pump_h3, to_h3_headers};
use crate::{Channel, RpcError};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use grpcx_crypto::TlsConfig;

impl StreamChannel {
    /// Connect to a `grpcx/h3` server at `addr` (UDP
    /// `"host:port"`); `liveness` overrides the transport's
    /// keepalive and idle timeout.
    ///
    /// # Errors
    /// The socket or the QUIC client could not be set up.
    /// Handshake failures surface on the calls.
    pub fn connect_h3(
        addr: &str,
        tls: &TlsConfig,
        server_name: &str,
        liveness: Option<Liveness>,
    ) -> Result<Self, RpcError> {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0")
            .and_then(|s| s.connect(addr).map(|()| s))
            .and_then(|s| s.set_nonblocking(true).map(|()| s))
            .map_err(|_| RpcError::Transport("udp: bind failed"))?;
        let mut channel = Channel::connect_h3(tls, server_name, addr)?;
        if let Some(l) = liveness {
            channel.set_link_liveness(l.keepalive, l.idle_timeout)?;
        }
        StreamChannel::spawn(addr, "grpcx-stream-h3", move |link| {
            grpcx_rt::block_on(drive(link, channel, sock));
        })
    }
}

async fn drive(link: Arc<Link>, mut channel: Channel, sock: std::net::UdpSocket) {
    use std::os::fd::AsRawFd;
    let fd = sock.as_raw_fd();
    let mut calls: BTreeMap<u64, H3Call> = BTreeMap::new();
    let err = loop {
        if link.stop.load(Ordering::Acquire) {
            break RpcError::Transport("stream: channel closed");
        }
        match round(&link, &mut channel, &sock, &mut calls) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => break e,
        }
        let wait = channel.h3_inner().ok().and_then(|i| i.next_wait());
        let either = grpcx_rt::race(grpcx_rt::readable(fd), link.wake.notified());
        match wait {
            Some(d) => {
                let _ = grpcx_rt::timeout(d, either).await;
            }
            None => {
                either.await;
            }
        }
        link.wakeups.fetch_add(1, Ordering::Relaxed);
    };
    link.die(err.clone());
    fail_all(&mut calls, err);
}

/// One pass: datagrams in, calls opened and moved, datagrams
/// out. `Ok(true)` when anything moved.
fn round(
    link: &Link,
    channel: &mut Channel,
    sock: &std::net::UdpSocket,
    calls: &mut BTreeMap<u64, H3Call>,
) -> Result<bool, RpcError> {
    let mut progressed = false;
    let mut buf = [0u8; 65536];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => {
                progressed = true;
                for out in pump_h3(channel, Some(&buf[..n]))? {
                    let _ = sock.send(&out);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                if !channel.is_ready() {
                    return Err(RpcError::Transport(crate::transport_common::UDP_REFUSED));
                }
            }
            Err(_) => return Err(RpcError::Transport("udp: recv failed")),
        }
    }
    let inner = channel.h3_inner()?;
    if inner.is_ready() {
        link.ready.store(true, Ordering::Release);
        for o in link.take_opens() {
            let rs = inner
                .conn
                .send_request(&to_h3_headers(&o.headers))
                .map_err(map_h3)?;
            inner.conn.set_request_body_cap(&rs, BODY_CAP);
            calls.insert(rs.stream_id().0, H3Call::new(rs, o.shared, true));
            progressed = true;
        }
    }
    progressed |= service(&mut inner.conn, calls)?;
    let outs = pump_h3(channel, None)?;
    progressed |= !outs.is_empty();
    for out in outs {
        let _ = sock.send(&out);
    }
    Ok(progressed)
}
