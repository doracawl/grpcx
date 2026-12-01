//! RFC 9000 §18 transport parameters — the flow-control subset.
//!
//! Each parameter is `id varint | length varint | value`. Only
//! the integer parameters that set initial flow-control credit
//! and stream-count limits are produced and read here; every
//! other id is skipped on decode, as §18.1 requires for unknown
//! ids.

use crate::Error;
use crate::varint::{MAX_VARINT, read_varint, write_varint};
use alloc::vec::Vec;

const ID_MAX_IDLE_TIMEOUT: u64 = 0x01;
const ID_INITIAL_MAX_DATA: u64 = 0x04;
const ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const ID_INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
const ID_INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
const ID_INITIAL_MAX_STREAMS_UNI: u64 = 0x09;

/// Default per-stream receive window (bytes) for
/// [`TransportParams::default`].
pub const DEFAULT_STREAM_WINDOW: u64 = 1 << 20;
/// Default connection receive window (bytes) for
/// [`TransportParams::default`].
pub const DEFAULT_CONNECTION_WINDOW: u64 = 16 << 20;
/// Default number of bidirectional streams the peer may have
/// open at once (re-granted with MAX_STREAMS as they close).
pub const DEFAULT_MAX_STREAMS_BIDI: u64 = 128;
/// Default number of unidirectional streams the peer may have
/// open at once (HTTP/3 needs three).
pub const DEFAULT_MAX_STREAMS_UNI: u64 = 16;

/// RFC 9000 §4.6: a stream count above 2^60 cannot be encoded
/// as a stream id.
pub(crate) const MAX_STREAM_COUNT: u64 = 1 << 60;

/// The flow-control transport parameters one endpoint
/// announces. The credits a receiver announces are also the
/// windows it re-grants as the application reads, so they
/// bound how much unread data the receiver ever buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportParams {
    /// `initial_max_data`: connection-wide credit.
    pub initial_max_data: u64,
    /// `initial_max_stream_data_bidi_local`: credit on
    /// bidirectional streams the announcing endpoint opened.
    pub initial_max_stream_data_bidi_local: u64,
    /// `initial_max_stream_data_bidi_remote`: credit on
    /// bidirectional streams the peer opened.
    pub initial_max_stream_data_bidi_remote: u64,
    /// `initial_max_stream_data_uni`: credit on
    /// unidirectional streams the peer opened.
    pub initial_max_stream_data_uni: u64,
    /// `initial_max_streams_bidi`.
    pub initial_max_streams_bidi: u64,
    /// `initial_max_streams_uni`.
    pub initial_max_streams_uni: u64,
}

impl Default for TransportParams {
    fn default() -> Self {
        Self::with_windows(DEFAULT_STREAM_WINDOW, DEFAULT_CONNECTION_WINDOW)
    }
}

impl TransportParams {
    /// Every stream class gets `stream_window`, the
    /// connection gets `connection_window`; stream counts are
    /// [`DEFAULT_MAX_STREAMS_BIDI`] and
    /// [`DEFAULT_MAX_STREAMS_UNI`].
    pub fn with_windows(stream_window: u64, connection_window: u64) -> Self {
        let s = stream_window.min(MAX_VARINT);
        TransportParams {
            initial_max_data: connection_window.min(MAX_VARINT),
            initial_max_stream_data_bidi_local: s,
            initial_max_stream_data_bidi_remote: s,
            initial_max_stream_data_uni: s,
            initial_max_streams_bidi: DEFAULT_MAX_STREAMS_BIDI,
            initial_max_streams_uni: DEFAULT_MAX_STREAMS_UNI,
        }
    }

    /// Encode as the `quic_transport_parameters` extension body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        for (id, v) in [
            (ID_INITIAL_MAX_DATA, self.initial_max_data),
            (
                ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                self.initial_max_stream_data_bidi_local,
            ),
            (
                ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                self.initial_max_stream_data_bidi_remote,
            ),
            (
                ID_INITIAL_MAX_STREAM_DATA_UNI,
                self.initial_max_stream_data_uni,
            ),
            (ID_INITIAL_MAX_STREAMS_BIDI, self.initial_max_streams_bidi),
            (ID_INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni),
        ] {
            push_varint(&mut out, id);
            let mut val = [0u8; 8];
            let n = write_varint(v.min(MAX_VARINT), &mut val).expect("clamped to MAX_VARINT");
            push_varint(&mut out, n as u64);
            out.extend_from_slice(&val[..n]);
        }
        out
    }

    /// [`encode`](Self::encode) plus `max_idle_timeout` (RFC
    /// 9000 §18.2, milliseconds), for a server that enforces an
    /// idle bound and lets the peer know.
    pub fn encode_with_max_idle_timeout(&self, ms: u64) -> Vec<u8> {
        let mut out = self.encode();
        let mut val = [0u8; 8];
        let n = write_varint(ms.min(MAX_VARINT), &mut val).expect("clamped to MAX_VARINT");
        push_varint(&mut out, ID_MAX_IDLE_TIMEOUT);
        push_varint(&mut out, n as u64);
        out.extend_from_slice(&val[..n]);
        out
    }

    /// Decode an extension body. Absent parameters take the
    /// RFC default of 0; unknown ids are skipped.
    ///
    /// # Errors
    /// [`Error::BadConfig`] on a truncated entry, a value that
    /// is not exactly one varint, a stream count above 2^60,
    /// or any id (known or not) given twice (§18.1).
    pub fn decode(mut buf: &[u8]) -> Result<Self, Error> {
        let mut p = TransportParams {
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
        };
        let mut ids: Vec<u64> = Vec::new();
        while !buf.is_empty() {
            let id = read_varint(&mut buf).map_err(|_| Error::BadConfig)?;
            ids.push(id);
            let len = read_varint(&mut buf).map_err(|_| Error::BadConfig)? as usize;
            if buf.len() < len {
                return Err(Error::BadConfig);
            }
            let (mut value, rest) = buf.split_at(len);
            buf = rest;
            let slot = match id {
                ID_INITIAL_MAX_DATA => &mut p.initial_max_data,
                ID_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => &mut p.initial_max_stream_data_bidi_local,
                ID_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    &mut p.initial_max_stream_data_bidi_remote
                }
                ID_INITIAL_MAX_STREAM_DATA_UNI => &mut p.initial_max_stream_data_uni,
                ID_INITIAL_MAX_STREAMS_BIDI => &mut p.initial_max_streams_bidi,
                ID_INITIAL_MAX_STREAMS_UNI => &mut p.initial_max_streams_uni,
                _ => continue,
            };
            *slot = read_varint(&mut value).map_err(|_| Error::BadConfig)?;
            if !value.is_empty() {
                return Err(Error::BadConfig);
            }
        }
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1])
            || p.initial_max_streams_bidi > MAX_STREAM_COUNT
            || p.initial_max_streams_uni > MAX_STREAM_COUNT
        {
            return Err(Error::BadConfig);
        }
        Ok(p)
    }
}

fn push_varint(out: &mut Vec<u8>, v: u64) {
    let mut b = [0u8; 8];
    let n = write_varint(v, &mut b).expect("ids and lengths are small");
    out.extend_from_slice(&b[..n]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_timeout_rides_along_and_is_skipped_on_decode() {
        let p = TransportParams::default();
        let b = p.encode_with_max_idle_timeout(30_000);
        assert_eq!(&b[..p.encode().len()], &p.encode()[..]);
        assert_eq!(
            &b[p.encode().len()..],
            &[0x01, 0x04, 0x80, 0x00, 0x75, 0x30]
        );
        assert_eq!(TransportParams::decode(&b), Ok(p));
    }

    #[test]
    fn round_trip() {
        let p = TransportParams::with_windows(256 * 1024, 4 << 20);
        assert_eq!(TransportParams::decode(&p.encode()), Ok(p));
    }

    #[test]
    fn unknown_ids_are_skipped_and_absent_ids_are_zero() {
        // id 0x01 (max_idle_timeout) = 30000, then initial_max_data = 64
        let buf = [0x01, 0x04, 0x80, 0x00, 0x75, 0x30, 0x04, 0x01, 0x40];
        assert!(TransportParams::decode(&buf).is_err()); // 0x40 alone is a truncated 2-byte varint
        let buf = [0x01, 0x04, 0x80, 0x00, 0x75, 0x30, 0x04, 0x02, 0x40, 0x40];
        let p = TransportParams::decode(&buf).unwrap();
        assert_eq!(p.initial_max_data, 64);
        assert_eq!(p.initial_max_stream_data_bidi_local, 0);
    }

    #[test]
    fn rejects_duplicates_truncation_and_trailing_bytes() {
        assert!(TransportParams::decode(&[0x04, 0x01, 0x05, 0x04, 0x01, 0x06]).is_err());
        // an unknown id given twice is a duplicate too
        assert!(TransportParams::decode(&[0x21, 0x00, 0x04, 0x01, 0x05, 0x21, 0x00]).is_err());
        assert!(TransportParams::decode(&[0x21, 0x00, 0x22, 0x00]).is_ok());
        // a stream count above 2^60
        let over = TransportParams {
            initial_max_streams_uni: MAX_STREAM_COUNT + 1,
            ..TransportParams::default()
        };
        assert!(TransportParams::decode(&over.encode()).is_err());
        assert!(TransportParams::decode(&[0x04, 0x05, 0x01]).is_err());
        assert!(TransportParams::decode(&[0x04, 0x02, 0x05, 0x00]).is_err());
        // legacy opaque bytes some callers still pass
        assert!(TransportParams::decode(b"grpcx-c").is_err());
        assert!(TransportParams::decode(b"grpcx-s").is_err());
    }
}
