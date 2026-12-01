//! Connection ids and the transport parameters that bind
//! them (RFC 9000 §7.3): every endpoint picks random ids, the
//! server learns the client's from its first Initial, and
//! each side checks the ids the peer authenticated in its
//! transport parameters.

use super::Connection;
use crate::Error;
use crate::initial::Side;
use crate::varint::{read_varint, write_varint};
use crate::wire::cid_from_bytes;
use crate::{ConnectionId, TransportParams};
use alloc::vec::Vec;
use grpcx_crypto::quic_handshake::{QuicEndpoint, QuicVersion};

/// Length of the connection ids this endpoint issues. A
/// server routes short-header packets by their first
/// `LOCAL_CID_LEN` bytes after the flags byte.
pub const LOCAL_CID_LEN: usize = 8;

const ID_ORIGINAL_DCID: u64 = 0x00;
const ID_INITIAL_SCID: u64 = 0x0f;
const ID_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
/// `reset_stream_at` (draft-ietf-quic-reliable-stream-reset),
/// empty: we take RESET_STREAM_AT frames. WebTransport requires
/// it of both ends, and WebKit on macOS opens no session without it.
const ID_RESET_STREAM_AT: u64 = 0x17_f758_6d2c_b571;
/// Parameters only a server may send (RFC 9000 §18.2):
/// original_destination_connection_id, stateless_reset_token,
/// preferred_address, retry_source_connection_id.
const SERVER_ONLY: [u64; 4] = [ID_ORIGINAL_DCID, 0x02, 0x0d, 0x10];
/// Every connection accepts DATAGRAM frames (RFC 9221) of
/// this size and announces it.
const MAX_DATAGRAM_FRAME_SIZE: u64 = 65535;

/// A fresh random connection id of [`LOCAL_CID_LEN`] bytes.
///
/// # Errors
/// [`Error::Internal`] when the system randomness source fails.
pub fn random_cid() -> Result<ConnectionId, Error> {
    let mut b = [0u8; LOCAL_CID_LEN];
    grpcx_crypto::fill_random(&mut b).map_err(|_| Error::Internal)?;
    cid_from_bytes(&b)
}

/// The id/length/value entries of a transport-parameter blob,
/// or `None` when it is not one (callers may pass opaque bytes;
/// those are sent unchanged and never validated).
fn entries(mut buf: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let id = read_varint(&mut buf).ok()?;
        let len = read_varint(&mut buf).ok()? as usize;
        if buf.len() < len {
            return None;
        }
        let (v, rest) = buf.split_at(len);
        out.push((id, v));
        buf = rest;
    }
    Some(out)
}

fn push_entry(out: &mut Vec<u8>, id: u64, value: &[u8]) {
    let mut b = [0u8; 8];
    for v in [id, value.len() as u64] {
        let n = write_varint(v, &mut b).expect("small values");
        out.extend_from_slice(&b[..n]);
    }
    out.extend_from_slice(value);
}

/// Append the connection-id parameters (and the datagram
/// size) to the caller's parameters, skipping ids the caller
/// already set.
pub(super) fn with_cid_params(
    mut params: Vec<u8>,
    original_dcid: Option<&ConnectionId>,
    initial_scid: &ConnectionId,
) -> Vec<u8> {
    let Some(present) = entries(&params).map(|e| e.iter().map(|x| x.0).collect::<Vec<_>>()) else {
        return params;
    };
    let mut dgram = [0u8; 8];
    let n = write_varint(MAX_DATAGRAM_FRAME_SIZE, &mut dgram).expect("small value");
    let mut add: Vec<(u64, Vec<u8>)> = Vec::new();
    if let Some(o) = original_dcid {
        add.push((ID_ORIGINAL_DCID, o.bytes[..o.len as usize].to_vec()));
    }
    add.push((
        ID_INITIAL_SCID,
        initial_scid.bytes[..initial_scid.len as usize].to_vec(),
    ));
    add.push((ID_MAX_DATAGRAM_FRAME_SIZE, dgram[..n].to_vec()));
    add.push((ID_RESET_STREAM_AT, Vec::new()));
    for (id, v) in add {
        if !present.contains(&id) {
            push_entry(&mut params, id, &v);
        }
    }
    params
}

impl Connection {
    /// Server: the client's first Initial named `odcid`; start
    /// TLS with parameters that echo it and announce our id.
    pub(super) fn start_server_tls(&mut self, odcid: &ConnectionId) -> Result<(), Error> {
        let Some((tls, base)) = self.server_setup.take() else {
            return Ok(());
        };
        let params = with_cid_params(base, Some(odcid), &self.our_cid);
        self.endpoint = QuicEndpoint::new_server(&tls, QuicVersion::V1, params)
            .map_err(|_| Error::BadCrypto)?;
        Ok(())
    }

    /// RFC 9000 §7.3: the ids in the peer's parameters must
    /// match the ones on its packets, and a client sends none
    /// of the server-only parameters (§18.2). Opaque blobs on
    /// our side skip the check; with real parameters of ours,
    /// a peer blob that does not decode is refused by
    /// `resolve_peer_params` right after this.
    pub(super) fn check_peer_cids(&self, raw: &[u8]) -> Result<(), Error> {
        if self.flow.local.is_none() || TransportParams::decode(raw).is_err() {
            return Ok(());
        }
        let Some(list) = entries(raw) else {
            return Ok(());
        };
        let get = |id: u64| list.iter().find(|e| e.0 == id).map(|e| e.1);
        let peer = &self.peer_cid.bytes[..self.peer_cid.len as usize];
        if get(ID_INITIAL_SCID) != Some(peer) {
            return Err(Error::TransportParameter);
        }
        match self.side {
            Side::Client => {
                if get(ID_ORIGINAL_DCID) != Some(self.initial_dcid.as_slice()) {
                    return Err(Error::TransportParameter);
                }
            }
            Side::Server => {
                if SERVER_ONLY.iter().any(|&id| get(id).is_some()) {
                    return Err(Error::TransportParameter);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn cid(b: &[u8]) -> ConnectionId {
        cid_from_bytes(b).unwrap()
    }

    #[test]
    fn appends_ids_once_and_leaves_opaque_blobs() {
        let base = TransportParams::default().encode();
        let p = with_cid_params(base.clone(), Some(&cid(&[1; 8])), &cid(&[2; 8]));
        let list = entries(&p).unwrap();
        assert_eq!(list.iter().filter(|e| e.0 == ID_ORIGINAL_DCID).count(), 1);
        assert_eq!(
            list.iter().find(|e| e.0 == ID_INITIAL_SCID).unwrap().1,
            &[2; 8]
        );
        assert!(TransportParams::decode(&p).is_ok());
        assert_eq!(
            list.iter().find(|e| e.0 == ID_RESET_STREAM_AT).unwrap().1,
            &[] as &[u8]
        );
        let again = with_cid_params(p.clone(), Some(&cid(&[3; 8])), &cid(&[4; 8]));
        assert_eq!(again, p);
        // a zero-length id is a valid value
        let empty = with_cid_params(base, None, &cid(&[]));
        let list = entries(&empty).unwrap();
        assert_eq!(
            list.iter().find(|e| e.0 == ID_INITIAL_SCID).unwrap().1,
            &[] as &[u8]
        );
        // a truncated entry makes the blob opaque
        assert_eq!(
            with_cid_params(vec![0x04, 0x05, 0x01], None, &cid(&[1; 8])),
            vec![0x04, 0x05, 0x01]
        );
    }

    #[test]
    fn a_client_checks_the_ids_in_the_server_parameters() {
        let mut c = super::super::hostile_tests::client();
        let server_id = cid(&[9; 8]);
        c.peer_cid = server_id;
        let odcid = cid(&c.initial_dcid);
        let base = TransportParams::default().encode();
        let good = with_cid_params(base.clone(), Some(&odcid), &server_id);
        assert_eq!(c.check_peer_cids(&good), Ok(()));
        // another original id, another source id, or none at all
        let wrong = with_cid_params(base.clone(), Some(&cid(&[1; 8])), &server_id);
        assert_eq!(c.check_peer_cids(&wrong), Err(Error::TransportParameter));
        let wrong = with_cid_params(base.clone(), Some(&odcid), &cid(&[2; 8]));
        assert_eq!(c.check_peer_cids(&wrong), Err(Error::TransportParameter));
        assert_eq!(c.check_peer_cids(&base), Err(Error::TransportParameter));
        // opaque legacy bytes are not checked
        assert_eq!(c.check_peer_cids(b"grpcx-s"), Ok(()));
    }

    #[test]
    fn a_server_refuses_server_only_parameters_from_a_client() {
        let mut c = super::super::hostile_tests::client();
        c.side = Side::Server;
        let client_id = cid(&[5; 8]);
        c.peer_cid = client_id;
        let base = with_cid_params(TransportParams::default().encode(), None, &client_id);
        assert_eq!(c.check_peer_cids(&base), Ok(()));
        for (id, len) in [(0x00u64, 8usize), (0x02, 16), (0x0d, 41), (0x10, 8)] {
            let mut p = base.clone();
            push_entry(&mut p, id, &vec![1u8; len]);
            assert_eq!(
                c.check_peer_cids(&p),
                Err(Error::TransportParameter),
                "id {id:#x}"
            );
        }
    }

    #[test]
    fn random_ids_differ() {
        let (a, b) = (random_cid().unwrap(), random_cid().unwrap());
        assert_eq!(a.len as usize, LOCAL_CID_LEN);
        assert_ne!(a, b);
    }
}
