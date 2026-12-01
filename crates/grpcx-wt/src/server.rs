//! Server side of the CONNECT bootstrap for callers that own
//! the request queue (a server answering several paths), and
//! the drain signal.

use crate::capsule::encode_drain_capsule;
use crate::connect::{build_connect_response_headers, validate_connect_request};
use crate::{Error, Session, SessionSide};
use alloc::vec::Vec;
use grpcx_h3::{Header, RequestStream};

fn header(name: &[u8], value: &[u8]) -> Header {
    Header {
        name: name.to_vec(),
        value: value.to_vec(),
    }
}

impl Session {
    pub(crate) fn new_server(req: RequestStream) -> Self {
        Self::blank(req, SessionSide::Server, true)
    }

    /// Answer an accepted request whose `headers` have arrived.
    /// A WebTransport CONNECT for `path` gets `200` and becomes
    /// a session; one for another path gets `404`, anything
    /// else `400`, and both return `Ok(None)` with the request
    /// stream finished.
    pub fn answer(
        h3: &mut grpcx_h3::Connection,
        req: RequestStream,
        headers: &[Header],
        path: &[u8],
    ) -> Result<Option<Self>, Error> {
        let status: &[u8] = match validate_connect_request(headers) {
            Ok((_, p)) if p == path => b"200",
            Ok(_) => b"404",
            Err(_) => b"400",
        };
        if status != b"200" {
            h3.write_headers(&req, &[header(b":status", status)])?;
            h3.finish(&req)?;
            return Ok(None);
        }
        h3.write_headers(&req, &build_connect_response_headers())?;
        Ok(Some(Self::new_server(req)))
    }

    /// Tell the peer this session will close soon
    /// (`DRAIN_WEBTRANSPORT_SESSION`); streams keep working.
    pub fn drain(&mut self, h3: &mut grpcx_h3::Connection) -> Result<(), Error> {
        if self.closed {
            return Err(Error::SessionClosed);
        }
        let mut wire: Vec<u8> = Vec::new();
        encode_drain_capsule(&mut wire)?;
        h3.write_data(&self.bootstrap_stream, &wire)?;
        Ok(())
    }

    /// Release a stream of this session once both directions are
    /// done (finished, reset or stopped), whether or not it was
    /// classified or accepted yet; without it the stream's state
    /// and its count against the peer's limit stay.
    pub fn close_stream(&mut self, h3: &mut grpcx_h3::Connection, sid: grpcx_quic::StreamId) {
        self.unread_bi.remove(&sid.0);
        self.unread_uni.remove(&sid.0);
        // a stream reset before its prefix arrived, or before
        // the application accepted it, goes too
        self.unclassified_bi.remove(&sid.0);
        self.unclassified_uni.remove(&sid.0);
        self.pending_peer_bi.retain(|&s| s != sid.0);
        self.pending_peer_uni.retain(|&s| s != sid.0);
        h3.close_stream_raw(sid);
    }

    /// Peer streams this session still tracks (unclassified,
    /// unaccepted or holding unread bytes). Diagnostics.
    #[doc(hidden)]
    pub fn tracked_streams(&self) -> usize {
        self.unclassified_bi.len()
            + self.unclassified_uni.len()
            + self.pending_peer_bi.len()
            + self.pending_peer_uni.len()
            + self.unread_bi.len()
            + self.unread_uni.len()
    }

    /// `true` once the peer sent `DRAIN_WEBTRANSPORT_SESSION`.
    pub fn is_draining(&self) -> bool {
        self.draining
    }
}
