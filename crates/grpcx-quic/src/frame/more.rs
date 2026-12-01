//! Decoders for the longer frame bodies.

use super::{Frame, read_take, read_u8};
use crate::varint::read_varint;
use crate::{Error, StreamId};

/// RFC 9000 §19.15.
pub(super) fn decode_new_connection_id(buf: &mut &[u8]) -> Result<Frame, Error> {
    let sequence_number = read_varint(buf)?;
    let retire_prior_to = read_varint(buf)?;
    let cid_len = read_u8(buf)? as usize;
    if cid_len > 20 {
        return Err(Error::BadFrame);
    }
    let connection_id = read_take(buf, cid_len)?;
    let token_bytes = read_take(buf, 16)?;
    let mut stateless_reset_token = [0u8; 16];
    stateless_reset_token.copy_from_slice(&token_bytes);
    Ok(Frame::NewConnectionId {
        sequence_number,
        retire_prior_to,
        connection_id,
        stateless_reset_token,
    })
}

/// RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset,
/// type 0x24), which a peer may send once we announce
/// `reset_stream_at`. It is taken as a RESET_STREAM: the bytes
/// below the reliable size are not held back for the reader.
/// WebTransport puts only a stream's header there, and a reset
/// stream is dropped whole either way.
pub(super) fn decode_reset_stream_at(buf: &mut &[u8]) -> Result<Frame, Error> {
    let stream_id = StreamId(read_varint(buf)?);
    let application_error_code = read_varint(buf)?;
    let final_size = read_varint(buf)?;
    if read_varint(buf)? > final_size {
        return Err(Error::BadFrame);
    }
    Ok(Frame::ResetStream {
        stream_id,
        application_error_code,
        final_size,
    })
}

#[cfg(test)]
mod tests {
    use super::super::decode_frame;
    use super::*;

    #[test]
    fn reset_stream_at_reads_as_a_reset() {
        let wire = [0x24, 0x04, 0x07, 0x10, 0x03];
        let mut buf = &wire[..];
        assert_eq!(
            decode_frame(&mut buf),
            Ok(Frame::ResetStream {
                stream_id: StreamId(4),
                application_error_code: 7,
                final_size: 0x10,
            })
        );
        assert!(buf.is_empty());
        // a reliable size past the final size is malformed
        let mut bad = &[0x24, 0x04, 0x07, 0x03, 0x10][..];
        assert_eq!(decode_frame(&mut bad), Err(Error::BadFrame));
    }
}
