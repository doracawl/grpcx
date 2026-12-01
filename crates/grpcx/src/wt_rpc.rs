// gRPC over WebTransport: each call is one client-opened
// bidirectional stream carrying `grpcx/tcp-mux` records
// (`u32` big-endian length, then a mux frame) for mux stream
// 1 only. The server answers once the request has ended
// (END_STREAM), then finishes its side. A call ends when both
// sides finished, or when either side reset or stopped the
// stream.

use crate::tcpmux::TcpMuxServerConn;
use crate::transport_wt::{WtHandler, WtSessionIo, serve_wt_until};
use crate::{RpcError, Server};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use grpcx_crypto::TlsConfig;

/// The path `listen_wt` serves; browsers connect to
/// `https://<host>:<port>/grpcx`.
pub const WT_RPC_PATH: &str = "/grpcx";

struct Call {
    mux: TcpMuxServerConn,
    /// Response bytes not yet taken by the stream.
    out: Vec<u8>,
    answered: bool,
    fin_sent: bool,
    peer_fin: bool,
}

pub(crate) struct RpcOverWt {
    server: Server,
    calls: BTreeMap<u64, Call>,
    buf: Vec<u8>,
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

    /// Feed what arrived on `sid` and collect any response.
    fn advance(&mut self, sid: u64, io: &mut WtSessionIo<'_>) -> Result<(), RpcError> {
        let call = self.calls.get_mut(&sid).expect("caller walks live calls");
        self.buf.clear();
        let (_, fin) = io.read(sid, &mut self.buf);
        call.peer_fin |= fin;
        if !call.answered {
            for chunk in call.mux.pump(Some(&self.buf))? {
                call.out.extend_from_slice(&chunk);
            }
            if call.mux.dispatch(&self.server)? > 0 {
                call.answered = true;
                for chunk in call.mux.pump(None)? {
                    call.out.extend_from_slice(&chunk);
                }
            }
        }
        if call.fin_sent {
            return Ok(());
        }
        let fin = call.answered;
        match io.write(sid, &call.out, fin) {
            Ok(n) => {
                call.out.drain(..n);
                call.fin_sent = fin && call.out.is_empty();
            }
            // the client stopped reading: nothing more to send
            Err(_) => call.fin_sent = true,
        }
        Ok(())
    }
}

impl WtHandler for RpcOverWt {
    fn poll(&mut self, io: &mut WtSessionIo<'_>) -> Result<(), RpcError> {
        while let Some(sid) = io.accept_bi() {
            self.calls.insert(
                sid,
                Call {
                    mux: self.server.accept_tcp_mux(),
                    out: Vec::new(),
                    answered: false,
                    fin_sent: false,
                    peer_fin: false,
                },
            );
        }
        // after accepting: a stream reset in the same round is
        // in `calls` by now; the session already released it
        for sid in io.take_resets() {
            self.calls.remove(&sid);
        }
        let sids: Vec<u64> = self.calls.keys().copied().collect();
        for sid in sids {
            self.advance(sid, io)?;
            let c = &self.calls[&sid];
            if c.fin_sent && c.peer_fin {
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
        stop: &core::sync::atomic::AtomicBool,
    ) -> Result<(), RpcError> {
        serve_wt_until(addr, tls, WT_RPC_PATH, stop, || {
            RpcOverWt::new(self.clone())
        })
    }

    /// [`listen_wt_until`](Self::listen_wt_until) without a
    /// stop flag — serves forever.
    pub fn listen_wt(&self, addr: &str, tls: &TlsConfig) -> Result<(), RpcError> {
        let stop = core::sync::atomic::AtomicBool::new(false);
        self.listen_wt_until(addr, tls, &stop)
    }
}
