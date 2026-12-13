use super::WtClient;
use crate::RpcError;
use crate::stream::client::{Link, Liveness, StreamChannel};
use grpcx_crypto::TlsConfig;
use std::net::{Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::IntoIter;

const CONNECT_WITHIN: Duration = Duration::from_secs(10);
const DEFAULT_LIVENESS: Liveness = Liveness {
    keepalive: Duration::from_secs(10),
    idle_timeout: Duration::from_secs(30),
};

impl StreamChannel {
    /// Connect over UDP to a grpcx WebTransport server at `addr`
    /// (`host:port`). TLS verifies `server_name` against the roots
    /// supplied in `tls`. The channel uses the server's
    /// [gRPC WebTransport path](crate::WT_RPC_PATH) and one bidirectional
    /// WebTransport stream for each RPC.
    ///
    /// Before the session is ready, resolved addresses are tried in order
    /// and share a ten-second handshake budget. All attempts use the
    /// original TLS name.
    ///
    /// # Errors
    /// The address could not be resolved, or the UDP socket or QUIC client
    /// could not be set up. Reactor and handshake failures surface on calls.
    pub fn connect_wt(
        addr: &str,
        tls: &TlsConfig,
        server_name: &str,
        liveness: Option<Liveness>,
    ) -> Result<Self, RpcError> {
        let addresses = addr
            .to_socket_addrs()
            .map_err(|_| RpcError::Transport("udp: address resolution failed"))?;
        connect_resolved(
            addresses.collect(),
            tls,
            server_name,
            liveness,
            CONNECT_WITHIN,
        )
    }
}

fn connect_resolved(
    addresses: Vec<SocketAddr>,
    tls: &TlsConfig,
    server_name: &str,
    liveness: Option<Liveness>,
    budget: Duration,
) -> Result<StreamChannel, RpcError> {
    let mut addresses = addresses.into_iter();
    let (socket, peer) =
        connect_udp(&mut addresses).ok_or(RpcError::Transport("udp: connect failed"))?;
    let authority = if server_name.parse::<Ipv6Addr>().is_ok() {
        format!("[{server_name}]:{}", peer.port())
    } else {
        format!("{server_name}:{}", peer.port())
    };
    let liveness = liveness.unwrap_or(DEFAULT_LIVENESS);
    let mut tls = tls.clone();
    tls.set_alpn(&[b"h3"]);
    let client = WtClient::new(&tls, server_name, liveness)?;
    let mut dial = Dial {
        addresses,
        authority: authority.clone(),
        tls,
        server_name: server_name.to_owned(),
        liveness,
        client,
        socket,
    };
    StreamChannel::spawn(&authority, "grpcx-stream-wt", move |link| {
        let error = match grpcx_rt::try_block_on(dial.drive(&link, budget)) {
            Ok(error) => error,
            Err(_) => RpcError::Transport("wt: reactor failed"),
        };
        link.die(error.clone());
        dial.client.fail_calls(&error);
    })
}

struct Dial {
    addresses: IntoIter<SocketAddr>,
    authority: String,
    tls: TlsConfig,
    server_name: String,
    liveness: Liveness,
    client: WtClient,
    socket: UdpSocket,
}

impl Dial {
    async fn drive(&mut self, link: &Link, budget: Duration) -> RpcError {
        let until = Instant::now() + budget;
        loop {
            let now = Instant::now();
            let left = until.saturating_duration_since(now);
            let candidates =
                u32::try_from(self.addresses.len().saturating_add(1)).unwrap_or(u32::MAX);
            let error = self
                .client
                .drive(link, &self.socket, &self.authority, now + left / candidates)
                .await;
            if link.ready.load(Ordering::Acquire)
                || link.stop.load(Ordering::Acquire)
                || Instant::now() >= until
            {
                return error;
            }
            let Some((socket, _)) = connect_udp(&mut self.addresses) else {
                return error;
            };
            match WtClient::new(&self.tls, &self.server_name, self.liveness) {
                Ok(client) => {
                    self.socket = socket;
                    self.client = client;
                }
                Err(error) => return error,
            }
        }
    }
}

fn connect_udp(addresses: &mut IntoIter<SocketAddr>) -> Option<(UdpSocket, SocketAddr)> {
    addresses.find_map(|peer| {
        let bind_addr = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_addr).ok()?;
        socket.connect(peer).ok()?;
        socket.set_nonblocking(true).ok()?;
        Some((socket, peer))
    })
}

#[cfg(test)]
#[path = "wt_client_connect_tests.rs"]
mod tests;
