//! Size limits a reader sets: `decode_frame_max` refuses a frame
//! by its declared length, before the payload arrives, and
//! `Reassembler::with_max_message` refuses a message that grows
//! past its limit over continuation frames.

use grpcx_ws::{
    Frame, Opcode, Reassembler, ReassemblyOutput, WsError, decode_frame_max, encode_frame,
};

fn wire(opcode: Opcode, fin: bool, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(
        &Frame {
            fin,
            opcode,
            payload: vec![7; len],
            ..Frame::default()
        },
        &mut out,
    );
    out
}

#[test]
fn a_frame_at_the_limit_decodes() {
    let w = wire(Opcode::Binary, true, 1000);
    let (f, used) = decode_frame_max(&w, 1000).unwrap();
    assert_eq!((f.payload.len(), used), (1000, w.len()));
}

#[test]
fn a_frame_past_the_limit_is_refused_from_its_header() {
    let w = wire(Opcode::Binary, true, 70_000);
    // the 64-bit length form: 2 + 8 header bytes, no payload yet
    assert_eq!(
        decode_frame_max(&w[..10], 65_536),
        Err(WsError::PayloadTooLarge)
    );
    assert_eq!(decode_frame_max(&w, 65_536), Err(WsError::PayloadTooLarge));
    // without a limit the same prefix only waits for more
    assert_eq!(
        decode_frame_max(&w[..10], usize::MAX),
        Err(WsError::Truncated)
    );
}

#[test]
fn a_fragmented_message_past_the_limit_is_refused() {
    let mut r = Reassembler::with_max_message(250);
    let first = Frame {
        fin: false,
        opcode: Opcode::Binary,
        payload: vec![1; 100],
        ..Frame::default()
    };
    let more = Frame {
        opcode: Opcode::Continuation,
        ..first.clone()
    };
    assert_eq!(r.feed(first.clone()), Ok(ReassemblyOutput::Pending));
    assert_eq!(r.feed(more.clone()), Ok(ReassemblyOutput::Pending));
    assert_eq!(r.feed(more.clone()), Err(WsError::PayloadTooLarge));
    // the refused message is gone: a new one starts clean
    assert_eq!(r.feed(first), Ok(ReassemblyOutput::Pending));
    let last = Frame { fin: true, ..more };
    match r.feed(last) {
        Ok(ReassemblyOutput::Message(m)) => assert_eq!(m.payload.len(), 200),
        other => panic!("{other:?}"),
    }
}
