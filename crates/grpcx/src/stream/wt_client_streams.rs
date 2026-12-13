use super::wt_error;
use crate::RpcError;
use crate::mux::{MUX_HEADERS, encode_header_list, encode_mux_frame};
use crate::stream::client::Open;
use crate::stream::wt::{WtStreamCall, append_record};
use crate::wt_rpc::MAX_HEADERS_RECORD;
use grpcx_h3::Connection;
use grpcx_quic::StreamId;
use grpcx_wt::Session;

const MUX_HEADER_BYTES: usize = 5;
const METADATA_LENGTH_BYTES: usize = 4;

pub(super) fn open_call(
    session: &mut Session,
    h3: &mut Connection,
    open: &Open,
) -> Result<StreamId, RpcError> {
    if session.is_draining() {
        return Err(RpcError::Transport("wt: session draining"));
    }
    let wire_size = open
        .headers
        .headers
        .iter()
        .fold(MUX_HEADER_BYTES, |size, (key, value)| {
            size.saturating_add(METADATA_LENGTH_BYTES)
                .saturating_add(key.len())
                .saturating_add(value.len())
        });
    if wire_size > MAX_HEADERS_RECORD {
        return Err(RpcError::Codec(
            "wt: request headers exceed record size cap",
        ));
    }
    let headers = encode_header_list(&open.headers);
    let frame = encode_mux_frame(1, MUX_HEADERS, false, &headers);
    let mut record = Vec::with_capacity(4 + frame.len());
    append_record(&mut record, &frame);
    let sid = session.open_bi(h3).map_err(wt_error)?.stream_id();
    if let Err(error) = session
        .write_stream(h3, sid, &record, false)
        .map_err(wt_error)
    {
        h3.reset_stream_raw(sid, 0);
        session.close_stream(h3, sid);
        return Err(error);
    }
    Ok(sid)
}

pub(super) fn advance_call(
    session: &mut Session,
    h3: &mut Connection,
    sid: StreamId,
    call: &mut WtStreamCall,
    incoming: &mut Vec<u8>,
) -> Result<bool, RpcError> {
    if call.wants_input() {
        incoming.clear();
        let (len, fin) = session.read_stream(h3, sid, incoming);
        if len > 0 || fin {
            call.feed(incoming, fin)?;
        }
    }
    let (bytes, fin) = call.produce(h3.raw_send_capacity(sid));
    if !bytes.is_empty() || fin {
        session
            .write_stream(h3, sid, &bytes, fin)
            .map_err(wt_error)?;
    }
    Ok(call.done())
}
