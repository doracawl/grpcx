use super::client::{Link, Liveness, StreamChannel};
use super::wt::WtStreamCall;
use crate::quic_router::wait_until;
use crate::transport_h3::map_h3;
use crate::{RpcError, WT_RPC_PATH};
use grpcx_crypto::TlsConfig;
use grpcx_h3::{Connection, Settings};
use grpcx_quic::{QuicConnection, StreamId, TransportParams};
use grpcx_wt::Session;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[path = "wt_client_streams.rs"]
mod streams;
use streams::{advance_call, open_call};

const CONNECT_WITHIN: Duration = Duration::from_secs(10);
const READS_PER_ROUND: usize = 64;
const DEFAULT_LIVENESS: Liveness = Liveness {
    keepalive: Duration::from_secs(10),
    idle_timeout: Duration::from_secs(30),
};

impl StreamChannel {
    /// Connect over UDP to a grpcx WebTransport server at `addr`
    /// (`host:port`). TLS verifies `server_name` against the roots
    /// supplied in `tls`. The channel uses the server's
    /// [gRPC WebTransport path](WT_RPC_PATH) and one bidirectional
    /// WebTransport stream for each RPC.
    ///
    /// # Errors
    /// The UDP socket or QUIC client could not be set up. TLS and
    /// WebTransport handshake failures surface on the calls.
    pub fn connect_wt(
        addr: &str,
        tls: &TlsConfig,
        server_name: &str,
        liveness: Option<Liveness>,
    ) -> Result<Self, RpcError> {
        let (socket, peer) = connect_udp(addr)?;
        let authority = if server_name.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{server_name}]:{}", peer.port())
        } else {
            format!("{server_name}:{}", peer.port())
        };
        let driver = WtClient::new(tls, server_name, liveness.unwrap_or(DEFAULT_LIVENESS))?;
        let connect_authority = authority.clone();
        Self::spawn(&authority, "grpcx-stream-wt", move |link| {
            grpcx_rt::block_on(driver.drive(link, socket, &connect_authority));
        })
    }
}

fn connect_udp(addr: &str) -> Result<(UdpSocket, SocketAddr), RpcError> {
    let addresses = addr
        .to_socket_addrs()
        .map_err(|_| RpcError::Transport("udp: address resolution failed"))?;
    for peer in addresses {
        let bind_addr = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        if let Ok(socket) = UdpSocket::bind(bind_addr)
            .and_then(|socket| socket.connect(peer).map(|()| socket))
            .and_then(|socket| socket.set_nonblocking(true).map(|()| socket))
        {
            return Ok((socket, peer));
        }
    }
    Err(RpcError::Transport("udp: connect failed"))
}

struct WtClient {
    h3: Connection,
    session: Option<Session>,
    calls: BTreeMap<u64, WtStreamCall>,
    incoming: Vec<u8>,
    epoch: Instant,
}

impl WtClient {
    fn new(tls: &TlsConfig, name: &str, liveness: Liveness) -> Result<Self, RpcError> {
        let micros = |d: Duration| u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        let mut tls = tls.clone();
        tls.set_alpn(&[b"h3"]);
        let idle_timeout_us = micros(liveness.idle_timeout);
        let idle_timeout_ms = if idle_timeout_us == u64::MAX {
            0
        } else {
            idle_timeout_us / 1_000
        };
        let params = TransportParams::default().encode_with_max_idle_timeout(idle_timeout_ms);
        let quic = QuicConnection::new_client(&tls, name, params)
            .map_err(|_| RpcError::Transport("quic client construction failed"))?;
        let settings = Settings {
            enable_connect_protocol: true,
            h3_datagram: true,
            webtransport: true,
            ..Settings::default()
        };
        let mut h3 = Connection::new_client(quic, settings).map_err(map_h3)?;
        h3.set_link_liveness_us(micros(liveness.keepalive), idle_timeout_us);
        h3.track_raw_resets();
        Ok(Self {
            h3,
            session: None,
            calls: BTreeMap::new(),
            incoming: Vec::new(),
            epoch: Instant::now(),
        })
    }

    async fn drive(mut self, link: Arc<Link>, socket: UdpSocket, authority: &str) {
        let fd = socket.as_raw_fd();
        let error = loop {
            if link.stop.load(Ordering::Acquire) {
                break RpcError::Transport("stream: channel closed");
            }
            let connecting = !link.ready.load(Ordering::Relaxed);
            let connect_left =
                connecting.then(|| CONNECT_WITHIN.saturating_sub(self.epoch.elapsed()));
            if connect_left == Some(Duration::ZERO) {
                break RpcError::Transport("wt: handshake timed out");
            }
            match self.round(&link, &socket, authority) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => break error,
            }
            let deadline = self.h3.next_deadline_us().filter(|&at| at != u64::MAX);
            let wait = wait_until(deadline, self.now_us())
                .into_iter()
                .chain(connect_left)
                .min();
            let wake = grpcx_rt::race(grpcx_rt::readable(fd), link.wake.notified());
            match wait {
                Some(wait) => {
                    let _ = grpcx_rt::timeout(wait, wake).await;
                }
                None => {
                    wake.await;
                }
            }
            link.wakeups.fetch_add(1, Ordering::Relaxed);
        };
        link.die(error.clone());
        for call in self.calls.values_mut() {
            call.fail(error.clone());
        }
        if let Some(session) = &mut self.session
            && session.is_ready()
            && session.close(&mut self.h3, 0, b"").is_ok()
        {
            let _ = self.pump(&socket, None);
        }
    }

    fn now_us(&self) -> u64 {
        self.epoch.elapsed().as_micros() as u64
    }

    fn round(
        &mut self,
        link: &Link,
        socket: &UdpSocket,
        authority: &str,
    ) -> Result<bool, RpcError> {
        let mut progressed = false;
        let mut datagram = [0; 65_536];
        for _ in 0..READS_PER_ROUND {
            match socket.recv(&mut datagram) {
                Ok(len) => {
                    self.pump(socket, Some(&datagram[..len]))?;
                    progressed = true;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                    return Err(RpcError::Transport(crate::transport_common::UDP_REFUSED));
                }
                Err(_) => return Err(RpcError::Transport("udp: recv failed")),
            }
        }
        self.service(link, authority)?;
        Ok(self.pump(socket, None)? || progressed)
    }

    fn pump(&mut self, socket: &UdpSocket, incoming: Option<&[u8]>) -> Result<bool, RpcError> {
        let packets = self.h3.pump_at(incoming, self.now_us()).map_err(map_h3)?;
        for packet in &packets {
            // QUIC loss recovery re-sends packets dropped by the socket
            match socket.send(packet) {
                Ok(_) => {}
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                    return Err(RpcError::Transport(crate::transport_common::UDP_REFUSED));
                }
                Err(_) => return Err(RpcError::Transport("udp: send failed")),
            }
        }
        Ok(!packets.is_empty())
    }

    fn service(&mut self, link: &Link, authority: &str) -> Result<(), RpcError> {
        let Some(session) = poll_session(&mut self.session, &mut self.h3, authority)? else {
            return Ok(());
        };
        link.ready.store(true, Ordering::Release);
        for open in link.take_opens() {
            match open_call(session, &mut self.h3, &open) {
                Ok(sid) => {
                    self.calls.insert(sid.0, WtStreamCall::new(open.shared));
                }
                Err(error) => open.shared.fail(error),
            }
        }
        for sid in self.h3.take_raw_resets() {
            if let Some(mut call) = self.calls.remove(&sid) {
                call.fail(RpcError::Transport("wt: stream reset"));
            }
            session.close_stream(&mut self.h3, StreamId(sid));
        }
        self.calls.retain(|&sid, call| {
            let sid = StreamId(sid);
            match advance_call(session, &mut self.h3, sid, call, &mut self.incoming) {
                Ok(false) => return true,
                Ok(true) => {}
                Err(error) => {
                    call.fail(error);
                    self.h3.reset_stream_raw(sid, 0);
                }
            }
            session.close_stream(&mut self.h3, sid);
            false
        });
        Ok(())
    }
}

fn poll_session<'a>(
    session: &'a mut Option<Session>,
    h3: &mut Connection,
    authority: &str,
) -> Result<Option<&'a mut Session>, RpcError> {
    if session.is_none() {
        let Some(settings) = h3.peer_settings() else {
            return Ok(None);
        };
        if !(settings.webtransport && settings.enable_connect_protocol && settings.h3_datagram) {
            return Err(RpcError::Transport("wt: peer did not offer WebTransport"));
        }
        *session = Some(
            Session::open(h3, authority.as_bytes(), WT_RPC_PATH.as_bytes()).map_err(wt_error)?,
        );
    }
    let session = session.as_mut().expect("session created above");
    if !session.poll_open(h3).map_err(wt_error)? {
        return Ok(None);
    }
    session.poll(h3).map_err(wt_error)?;
    if session.is_closed() {
        return Err(RpcError::Transport("wt: session closed"));
    }
    if session.accept_bi().map_err(wt_error)?.is_some()
        || session.accept_uni().map_err(wt_error)?.is_some()
    {
        return Err(RpcError::Transport("wt: unexpected server stream"));
    }
    while session.recv_datagram().is_some() {}
    Ok(Some(session))
}

fn wt_error(error: grpcx_wt::Error) -> RpcError {
    match error {
        grpcx_wt::Error::H3(error) => map_h3(error),
        grpcx_wt::Error::ConnectRejected(_) => RpcError::Transport("wt: CONNECT rejected"),
        _ => RpcError::Transport("wt: session error"),
    }
}
