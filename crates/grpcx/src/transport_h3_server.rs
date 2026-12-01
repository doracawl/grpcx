// Server side of `grpcx/h3`: one accepted connection, its
// request dispatch into the registered services, and the
// streaming calls it carries.

use super::{from_h3_headers, map_h3, to_h3_headers, write_message_frame};
use crate::{
    Metadata, RpcError, Server, Status, StatusCode, decode_all_frames, encode_response_headers,
    encode_trailers, parse_request_headers,
};
use alloc::string::ToString;
use alloc::vec::Vec;
use grpcx_crypto::TlsConfig;
use grpcx_h3::{Connection as H3Connection, Settings};
use grpcx_quic::{QuicConnection, TransportParams};

/// One accepted server-side H/3 connection. Owns the L5
/// session; [`pump`](Self::pump) moves datagrams,
/// [`dispatch`](Self::dispatch) routes completed requests
/// into the [`Server`]'s registered services.
pub struct ServerConn {
    conn: H3Connection,
    pending: Vec<grpcx_h3::RequestStream>,
    /// See `H3ClientInner::epoch` — same time stamping,
    /// server side.
    epoch: std::time::Instant,
    /// Set by a serve loop: streaming services need its runtime.
    cx: Option<crate::stream::ConnCtx>,
    calls: alloc::collections::BTreeMap<u64, crate::stream::h3::H3Call>,
}

impl Server {
    /// Create a server-side H/3 session (one per client
    /// connection). The caller shuttles datagrams between
    /// the returned [`ServerConn`] and its peer.
    pub fn accept_h3(&self, tls: &TlsConfig) -> Result<ServerConn, RpcError> {
        let cid =
            grpcx_quic::random_cid().map_err(|_| RpcError::Transport("quic: no randomness"))?;
        self.accept_h3_with_cid(tls, cid)
    }

    /// [`accept_h3`](Self::accept_h3) with the local
    /// connection id a router already picked.
    pub(crate) fn accept_h3_with_cid(
        &self,
        tls: &TlsConfig,
        cid: grpcx_quic::ConnectionId,
    ) -> Result<ServerConn, RpcError> {
        let quic =
            QuicConnection::new_server_with_cid(tls, TransportParams::default().encode(), cid)
                .map_err(|_| RpcError::Transport("quic server construction failed"))?;
        let mut conn = H3Connection::new_server(quic, Settings::default()).map_err(map_h3)?;
        // Server-side liveness is OFF by default (the gRPC
        // server convention): a blocking client doesn't
        // pump between calls, so probing/idle-killing
        // healthy-but-quiet clients would break connection
        // reuse. Opt in via `set_link_liveness` for
        // deployments that want idle-conn GC.
        conn.set_link_liveness_us(u64::MAX, u64::MAX);
        Ok(ServerConn {
            conn,
            pending: Vec::new(),
            epoch: std::time::Instant::now(),
            cx: None,
            calls: alloc::collections::BTreeMap::new(),
        })
    }
}

impl Drop for ServerConn {
    fn drop(&mut self) {
        crate::stream::h3::fail_all(
            &mut self.calls,
            RpcError::Transport("h3: connection closed"),
        );
    }
}

impl ServerConn {
    /// Feed one incoming datagram (or `None`) and collect
    /// outgoing datagrams.
    pub fn pump(&mut self, incoming: Option<&[u8]>) -> Result<Vec<Vec<u8>>, RpcError> {
        let now_us = self.epoch.elapsed().as_micros() as u64;
        self.conn.pump_at(incoming, now_us).map_err(map_h3)
    }

    /// Server handshake bound (µs), see
    /// `QuicConnection::set_handshake_timeout_us`.
    #[cfg(test)]
    pub(crate) fn set_handshake_timeout_us(&mut self, timeout_us: u64) {
        self.conn.set_handshake_timeout_us(timeout_us);
    }

    /// Set the QUIC 1-RTT plaintext budget per datagram —
    /// see [`Channel::set_datagram_budget`](crate::Channel::set_datagram_budget).
    pub fn set_datagram_budget(&mut self, plaintext_budget: usize) {
        self.conn.set_datagram_budget(plaintext_budget);
    }

    /// Tune this connection's link-liveness atom — see
    /// [`Channel::set_link_liveness`](crate::Channel::set_link_liveness).
    pub fn set_link_liveness(
        &mut self,
        keepalive: core::time::Duration,
        idle_timeout: core::time::Duration,
    ) {
        self.conn.set_link_liveness_us(
            keepalive.as_micros() as u64,
            idle_timeout.as_micros() as u64,
        );
    }

    /// `true` once the session is established.
    pub fn is_ready(&self) -> bool {
        self.conn.is_ready()
    }

    /// Accept newly-opened request streams and dispatch
    /// every request whose headers + full body have
    /// arrived. Returns the number of RPCs dispatched this
    /// cycle.
    pub fn dispatch(&mut self, server: &Server) -> Result<usize, RpcError> {
        while let Some(rs) = self.conn.accept_request().map_err(map_h3)? {
            self.pending.push(rs);
        }
        // a request reset before it completed never dispatches
        let conn = &self.conn;
        self.pending.retain(|rs| conn.request_exists(rs));

        let mut dispatched = self.start_streaming(server);
        let mut i = 0;
        while i < self.pending.len() {
            let headers_ready = self.conn.received_headers_ready(&self.pending[i]);
            let (_, fin) = self.conn.data_buffer_status(&self.pending[i]);
            if headers_ready && fin {
                let rs = self.pending.swap_remove(i);
                self.handle_one(server, &rs)?;
                dispatched += 1;
            } else {
                i += 1;
            }
        }
        if crate::stream::h3::service(&mut self.conn, &mut self.calls)? {
            dispatched += 1;
        }
        Ok(dispatched)
    }

    /// Hand this connection the serve loop's runtime and wake
    /// signal, which streaming services need.
    pub(crate) fn attach(&mut self, cx: crate::stream::ConnCtx) {
        self.cx = Some(cx);
    }

    /// Earliest QUIC deadline, as a wait from now.
    pub(crate) fn next_wait(&self) -> Option<core::time::Duration> {
        let now_us = self.epoch.elapsed().as_micros() as u64;
        crate::quic_router::wait_until(self.conn.next_deadline_us(), now_us)
    }

    /// Start a call for every pending request addressed to a
    /// streaming service. Returns how many started.
    fn start_streaming(&mut self, server: &Server) -> usize {
        let Some(cx) = self.cx.as_ref() else {
            return 0;
        };
        if !server.has_streaming() {
            return 0;
        }
        let mut started = 0;
        let mut i = 0;
        while i < self.pending.len() {
            let rs = self.pending[i];
            let target = self
                .conn
                .peek_headers(&rs)
                .and_then(|h| from_h3_headers(h).ok())
                .and_then(|m| parse_request_headers(&m).ok());
            let Some((service, method, meta)) = target else {
                i += 1;
                continue;
            };
            let Some(shared) =
                crate::stream::start_server_call(server, cx, &service, &method, &meta)
            else {
                i += 1;
                continue;
            };
            let _ = self.conn.read_headers(&rs);
            self.conn
                .set_request_body_cap(&rs, crate::stream::h3::BODY_CAP);
            let call = crate::stream::h3::H3Call::new(rs, shared, false);
            self.calls.insert(rs.stream_id().0, call);
            self.pending.swap_remove(i);
            started += 1;
        }
        started
    }

    fn handle_one(
        &mut self,
        server: &Server,
        rs: &grpcx_h3::RequestStream,
    ) -> Result<(), RpcError> {
        let hdrs = self
            .conn
            .read_headers(rs)
            .map_err(map_h3)?
            .expect("ready implies Some");
        let meta = match from_h3_headers(&hdrs) {
            Ok(m) => m,
            Err(_) => return self.respond_error(rs, StatusCode::InvalidArgument, "bad headers"),
        };
        let (service, method, user_meta) = match parse_request_headers(&meta) {
            Ok(t) => t,
            Err(_) => {
                return self.respond_error(rs, StatusCode::InvalidArgument, "malformed request");
            }
        };

        let mut body = Vec::new();
        let _ = self.conn.read_data(rs, &mut body).map_err(map_h3)?;
        let frames = match decode_all_frames(&body) {
            Ok(f) => f,
            Err(_) => return self.respond_error(rs, StatusCode::InvalidArgument, "bad frame"),
        };
        if frames.iter().any(|f| f.compressed) {
            return self.respond_error(rs, StatusCode::Unimplemented, "compression not negotiated");
        }
        let requests: Vec<Vec<u8>> = frames.into_iter().map(|f| f.payload).collect();

        let Some(svc) = server.find_service(&service) else {
            return self.respond_error(rs, StatusCode::Unimplemented, "unknown service");
        };

        // All four RpcKinds flow through the streaming
        // dispatch surface (unary services use its default
        // 1-in/1-out bridge). Each returned message gets
        // its own length-prefixed frame.
        match crate::dispatch_streaming_deadline(svc, &method, &user_meta, &requests) {
            Ok((responses, trailing)) => {
                self.conn
                    .write_headers(rs, &to_h3_headers(&encode_response_headers()))
                    .map_err(map_h3)?;
                for resp in responses {
                    write_message_frame(&mut self.conn, rs, &resp)?;
                }
                let trailers = encode_trailers(&Status::default(), &trailing);
                self.conn
                    .write_headers(rs, &to_h3_headers(&trailers))
                    .map_err(map_h3)?;
                self.conn.finish(rs).map_err(map_h3)?;
            }
            Err(RpcError::Status(status)) => {
                self.respond_status(rs, &status)?;
            }
            Err(_) => {
                self.respond_error(rs, StatusCode::Internal, "service failure")?;
            }
        }
        // Release the request's connection-side state —
        // without this every RPC leaks a dead stream entry
        // and the per-pump sweep degrades linearly (the
        // O(calls²) found by the v0.7 comparator).
        self.conn.close_request(rs);
        Ok(())
    }

    /// Trailers-only error response (the gRPC fast path):
    /// one HEADERS section carrying `:status 200` +
    /// `grpc-status` + `grpc-message`, then FIN.
    fn respond_status(
        &mut self,
        rs: &grpcx_h3::RequestStream,
        status: &Status,
    ) -> Result<(), RpcError> {
        let mut hdrs = encode_response_headers();
        hdrs.headers
            .extend(encode_trailers(status, &Metadata::default()).headers);
        self.conn
            .write_headers(rs, &to_h3_headers(&hdrs))
            .map_err(map_h3)?;
        self.conn.finish(rs).map_err(map_h3)
    }

    fn respond_error(
        &mut self,
        rs: &grpcx_h3::RequestStream,
        code: StatusCode,
        msg: &str,
    ) -> Result<(), RpcError> {
        self.respond_status(
            rs,
            &Status {
                code,
                message: msg.to_string(),
            },
        )
    }
}
