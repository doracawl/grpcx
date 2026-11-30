// `grpcx/wt` — the WebTransport server edge.
//
// Browsers reach a server through the WebTransport API:
// QUIC + HTTP/3 + an extended CONNECT that opens a session,
// then streams inside it. The QUIC router (`quic_router`)
// gives each connection a task; the task drives one H/3
// connection with WebTransport settings, answers the first
// CONNECT for the served path, and hands the session to a
// `WtHandler` every cycle. `listen_wt` plugs in the gRPC
// handler (`wt_rpc`).

use crate::RpcError;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use grpcx_crypto::TlsConfig;
use grpcx_h3::{Connection as H3Connection, RequestStream, Settings};
use grpcx_quic::{ConnectionId, QuicConnection, StreamId, TransportParams};
use grpcx_wt::Session;

/// Idle bound announced as `max_idle_timeout` and enforced.
const IDLE_TIMEOUT_MS: u64 = 30_000;
/// Quiet-link probe interval, well inside the idle bound.
const KEEPALIVE_US: u64 = 10_000_000;

/// Application side of one WebTransport session. `poll` runs
/// after every pump of the connection; it must not block.
pub trait WtHandler: Send + 'static {
    /// Do whatever stream work is ready.
    fn poll(&mut self, io: &mut WtSessionIo<'_>) -> Result<(), RpcError>;
}

/// Stream I/O on one session, lent to [`WtHandler::poll`].
/// Stream ids are QUIC stream ids.
pub struct WtSessionIo<'a> {
    h3: &'a mut H3Connection,
    session: &'a mut Session,
}

fn wt_err(_: grpcx_wt::Error) -> RpcError {
    RpcError::Transport("wt: session error")
}

impl WtSessionIo<'_> {
    /// Next bidirectional stream the client opened.
    pub fn accept_bi(&mut self) -> Option<u64> {
        let s = self.session.accept_bi().ok()??;
        Some(s.stream_id().0)
    }

    /// Open a bidirectional stream towards the client.
    pub fn open_bi(&mut self) -> Result<u64, RpcError> {
        let s = self.session.open_bi(self.h3).map_err(wt_err)?;
        Ok(s.stream_id().0)
    }

    /// Append received bytes to `out`: `(bytes, fin)`.
    pub fn read(&mut self, stream: u64, out: &mut Vec<u8>) -> (usize, bool) {
        self.session.read_stream(self.h3, StreamId(stream), out)
    }

    /// Queue bytes (and FIN) on `stream`. Returns how many
    /// bytes were taken; the rest waits for flow-control credit.
    pub fn write(&mut self, stream: u64, data: &[u8], fin: bool) -> Result<usize, RpcError> {
        self.session
            .write_stream(self.h3, StreamId(stream), data, fin)
            .map_err(wt_err)
    }

    /// Release `stream` once both directions are done (or after
    /// a reset): its state goes, and a client stream's slot is
    /// granted again.
    pub fn close(&mut self, stream: u64) {
        self.session.close_stream(self.h3, StreamId(stream));
    }

    /// Streams whose life ended by reset or stop-sending since
    /// the last call; the session has already released them
    /// (they will not be accepted later).
    pub fn take_resets(&mut self) -> Vec<u64> {
        let ended = self.h3.take_raw_resets();
        for &sid in &ended {
            // a reset stream may still sit unclassified or
            // unaccepted in the session
            self.session.close_stream(self.h3, StreamId(sid));
        }
        ended
    }
}

/// One connection: its H/3 state, the session once a CONNECT
/// for `path` was answered, and the handler.
pub(crate) struct WtConn<H> {
    conn: H3Connection,
    epoch: std::time::Instant,
    path: Vec<u8>,
    requests: Vec<RequestStream>,
    session: Option<Session>,
    handler: H,
}

impl<H: WtHandler> WtConn<H> {
    pub(crate) fn new(
        tls: &TlsConfig,
        cid: ConnectionId,
        path: &[u8],
        handler: H,
    ) -> Result<Self, RpcError> {
        let params = TransportParams::default().encode_with_max_idle_timeout(IDLE_TIMEOUT_MS);
        let quic = QuicConnection::new_server_with_cid(tls, params, cid)
            .map_err(|_| RpcError::Transport("quic server construction failed"))?;
        let settings = Settings {
            enable_connect_protocol: true,
            h3_datagram: true,
            webtransport: true,
            ..Settings::default()
        };
        let mut conn = H3Connection::new_server(quic, settings)
            .map_err(|_| RpcError::Transport("h3: server construction failed"))?;
        // a browser session ends when its page goes away; probe a
        // quiet link and drop it once nothing comes back
        conn.set_link_liveness_us(KEEPALIVE_US, IDLE_TIMEOUT_MS * 1_000);
        conn.track_raw_resets();
        Ok(Self {
            conn,
            epoch: std::time::Instant::now(),
            path: path.to_vec(),
            requests: Vec::new(),
            session: None,
            handler,
        })
    }

    pub(crate) fn pump(&mut self, incoming: Option<&[u8]>) -> Result<Vec<Vec<u8>>, RpcError> {
        let now_us = self.epoch.elapsed().as_micros() as u64;
        self.conn
            .pump_at(incoming, now_us)
            .map_err(|_| RpcError::Transport("h3: connection error"))
    }

    /// Answer CONNECTs and run the handler. `Ok(false)` once the
    /// session closed.
    pub(crate) fn service(&mut self) -> Result<bool, RpcError> {
        let h3 = |_| RpcError::Transport("h3: request error");
        while let Some(rs) = self.conn.accept_request().map_err(h3)? {
            self.requests.push(rs);
        }
        let mut i = 0;
        while i < self.requests.len() {
            let Some(headers) = self.conn.read_headers(&self.requests[i]).map_err(h3)? else {
                i += 1;
                continue;
            };
            let rs = self.requests.remove(i);
            // one session per connection: a second CONNECT
            // answers as if the path were unknown
            let path: &[u8] = if self.session.is_none() {
                &self.path
            } else {
                b""
            };
            if let Some(s) = Session::answer(&mut self.conn, rs, &headers, path).map_err(wt_err)? {
                self.session = Some(s);
            }
        }
        let Some(session) = self.session.as_mut() else {
            return Ok(true);
        };
        session.poll(&mut self.conn).map_err(wt_err)?;
        if session.is_closed() {
            return Ok(false);
        }
        let mut io = WtSessionIo {
            h3: &mut self.conn,
            session,
        };
        self.handler.poll(&mut io)?;
        Ok(true)
    }

    #[cfg(test)]
    pub(crate) fn handler_mut(&mut self) -> &mut H {
        &mut self.handler
    }

    #[cfg(test)]
    pub(crate) fn session_streams(&self) -> usize {
        self.session.as_ref().map_or(0, Session::tracked_streams)
    }

    /// Server shutdown: drain, then close the session.
    fn close(&mut self) {
        if let Some(s) = self.session.as_mut() {
            let _ = s.drain(&mut self.conn);
            let _ = s.close(&mut self.conn, 0, b"");
        }
    }
}

/// Per-connection task: datagrams in from the router's inbox,
/// replies straight out on the shared socket.
pub(crate) async fn drive_wt_conn<H: WtHandler>(mut c: WtConn<H>, a: crate::quic_router::Accepted) {
    let send = |outs: Vec<Vec<u8>>| {
        for out in outs {
            // best effort: QUIC loss recovery owns a drop
            let _ = a.sock.send_to(&out, a.peer);
        }
    };
    let mut idle = 0u32;
    loop {
        if a.stop.load(Ordering::Relaxed) {
            c.close();
            if let Ok(outs) = c.pump(None) {
                send(outs);
            }
            return;
        }
        let mut progressed = false;
        while let Ok(dg) = a.rx.try_recv() {
            progressed = true;
            let Ok(outs) = c.pump(Some(&dg)) else { return };
            send(outs);
        }
        match c.service() {
            Ok(true) => {}
            _ => return,
        }
        let Ok(outs) = c.pump(None) else { return };
        progressed |= !outs.is_empty();
        send(outs);
        if progressed {
            idle = 0;
        } else if idle < 4 {
            idle += 1;
            grpcx_rt::yield_now().await;
        } else {
            // park on the inbox until the next QUIC timer
            let now_us = c.epoch.elapsed().as_micros() as u64;
            let park = crate::quic_router::task_park(c.conn.next_deadline_us(), now_us);
            match grpcx_rt::timeout(park, a.rx.recv()).await {
                Ok(Some(dg)) => {
                    let Ok(outs) = c.pump(Some(&dg)) else { return };
                    send(outs);
                    idle = 0;
                }
                Ok(None) => return,
                Err(_) => {}
            }
        }
    }
}

/// Bind `addr` (UDP) and serve WebTransport sessions at `path`
/// until `stop` flips true; each connection's session is run
/// by a handler from `new_handler`. One session per
/// connection.
pub fn serve_wt_until<H, F>(
    addr: &str,
    tls: &TlsConfig,
    path: &str,
    stop: &AtomicBool,
    new_handler: F,
) -> Result<(), RpcError>
where
    H: WtHandler,
    F: Fn() -> H,
{
    crate::quic_router::serve(addr, stop, |a| {
        let c = WtConn::new(tls, a.cid, path.as_bytes(), new_handler()).ok()?;
        Some(drive_wt_conn(c, a))
    })
}
