//! Moving a request stream's bytes from QUIC into its state: DATA
//! payload goes to the body as it arrives, frames of other types
//! than HEADERS are skipped as they arrive, and HEADERS frames are
//! decoded once whole; one longer than the body cap resets its
//! stream.

use super::Connection;
use crate::{Error, Frame, decode_frame};
use alloc::vec::Vec;
use grpcx_quic::StreamId;

/// Longest frame header: a type and a length varint.
const MAX_FRAME_HEAD: usize = 16;

/// `H3_EXCESSIVE_LOAD` (RFC 9114 §8.1).
const H3_EXCESSIVE_LOAD: u64 = 0x107;

enum Next {
    Headers(Frame),
    /// Nothing whole yet.
    Wait,
    /// A HEADERS frame longer than the body cap.
    TooLarge,
}

impl Connection {
    /// Drain L4 bytes for one already-registered bidi `sid` into
    /// its `RequestState`, then run the H/3 frame decoder over
    /// what's accumulated. Used both by `pump`'s per-cycle
    /// `drain_request_streams` and by `accept_request` (which
    /// drains synchronously on pop so a just-accepted request's
    /// HEADERS are immediately available via `read_headers`).
    pub(super) fn drain_one_request(&mut self, sid: u64) -> Result<(), Error> {
        self.read_request_bytes(sid);
        // Deferred-drain cursor: draining `in_buf` once per frame
        // memmoved the whole tail every time; drain once on exit.
        let mut consumed: usize = 0;
        loop {
            match self.next_request_frame(sid, &mut consumed)? {
                Next::Headers(Frame::Headers {
                    encoded_field_section,
                }) => self.on_request_headers(sid, encoded_field_section)?,
                Next::Headers(_) => {}
                Next::Wait => break,
                Next::TooLarge => {
                    // this request only: the others on the
                    // connection go on
                    self.quic.cancel_stream(StreamId(sid), H3_EXCESSIVE_LOAD);
                    self.requests.remove(&sid);
                    self.incoming_requests.retain(|&s| s != sid);
                    return Ok(());
                }
            }
        }
        if consumed > 0 {
            let st = self.requests.get_mut(&sid).expect("registered sid");
            st.in_buf.drain(..consumed);
        }
        Ok(())
    }

    /// Read straight into the request's reassembly buffer, within
    /// its body cap. A capped request counts its unparsed bytes
    /// with its body: what stays in QUIC holds the peer back
    /// through the stream's credit.
    fn read_request_bytes(&mut self, sid: u64) {
        let st = self.requests.get_mut(&sid).expect("registered sid");
        let held = st.body.len() + st.in_buf.len();
        let (_, fin) = match st.body_cap {
            None => self.quic.read_stream(StreamId(sid), &mut st.in_buf),
            Some(cap) if held < cap => {
                self.quic
                    .read_stream_max(StreamId(sid), &mut st.in_buf, cap - held)
            }
            // only a HEADERS frame waits whole in `in_buf`, and one
            // longer than the cap is refused from its header: with
            // nothing else held, let one up to the cap complete
            Some(cap) if st.body.is_empty() => {
                let room = (cap + MAX_FRAME_HEAD).saturating_sub(st.in_buf.len());
                self.quic
                    .read_stream_max(StreamId(sid), &mut st.in_buf, room)
            }
            Some(_) => (0, false),
        };
        if fin {
            st.body_fin = true;
        }
    }

    /// Move DATA payload from `in_buf[*consumed..]` into the body,
    /// ignore frames of every other type than HEADERS (reserved
    /// types, and also types RFC 9114 §7.2 does not allow on a
    /// request stream, which it makes `H3_FRAME_UNEXPECTED`; they
    /// are not checked here) by dropping their payload as it
    /// arrives, and return the next whole HEADERS frame, if any.
    fn next_request_frame(&mut self, sid: u64, consumed: &mut usize) -> Result<Next, Error> {
        let st = self.requests.get_mut(&sid).expect("registered sid");
        loop {
            if st.payload_left > 0 {
                let avail = st.in_buf.len() - *consumed;
                let n = st.payload_left.min(avail as u64) as usize;
                if n == 0 {
                    return Ok(Next::Wait);
                }
                if !st.skip_payload {
                    // split borrow: body and in_buf are disjoint fields
                    let (body, in_buf) = (&mut st.body, &st.in_buf);
                    body.extend_from_slice(&in_buf[*consumed..*consumed + n]);
                }
                *consumed += n;
                st.payload_left -= n as u64;
                continue;
            }
            let mut cursor: &[u8] = &st.in_buf[*consumed..];
            let before_len = cursor.len();
            // a header still incomplete waits for more bytes
            let (Ok(ty), Ok(len)) = (
                crate::varint::read_varint(&mut cursor),
                crate::varint::read_varint(&mut cursor),
            ) else {
                return Ok(Next::Wait);
            };
            if ty != crate::frame::TYPE_HEADERS {
                *consumed += before_len - cursor.len();
                st.payload_left = len;
                st.skip_payload = ty != crate::frame::TYPE_DATA;
                continue;
            }
            if st.body_cap.is_some_and(|cap| len > cap as u64) {
                return Ok(Next::TooLarge);
            }
            let mut cursor: &[u8] = &st.in_buf[*consumed..];
            let Ok(f) = decode_frame(&mut cursor) else {
                return Ok(Next::Wait);
            };
            *consumed += before_len - cursor.len();
            return Ok(Next::Headers(f));
        }
    }

    fn on_request_headers(
        &mut self,
        sid: u64,
        encoded_field_section: Vec<u8>,
    ) -> Result<(), Error> {
        // First HEADERS = request / response header section;
        // second HEADERS = trailing section (RFC 9114 §4.1
        // `HEADERS DATA* HEADERS` — gRPC's `grpc-status` rides
        // there). Decoding goes against `peer_dynamic_table`; if
        // it's empty the path behaves identically to static-only.
        // A third HEADERS frame is a peer protocol violation and
        // is dropped.
        let slot = self.requests.get(&sid).map(|st| {
            (
                st.received_headers.is_some(),
                st.received_trailers.is_some(),
            )
        });
        let slot = match slot {
            Some((false, _)) => 0,    // leading section
            Some((true, false)) => 1, // trailing section
            _ => return Ok(()),       // excess — drop
        };
        let hdrs = crate::qpack::decode_field_section_with_table(
            &encoded_field_section,
            &self.peer_dynamic_table,
        )?;
        let st = self.requests.get_mut(&sid).expect("registered sid");
        if slot == 0 {
            st.received_headers = Some(hdrs);
        } else {
            st.received_trailers = Some(hdrs);
        }
        // Queue Section-Ack on the local decoder stream (flushed
        // next pump) — only for a section that referenced the
        // dynamic table: RFC 9204 §4.4.1 forbids it when the
        // Required Insert Count (first byte, encoded 0 = no
        // reference) is zero.
        if encoded_field_section.first() != Some(&0) {
            self.pending_section_acks.push(sid);
        }
        Ok(())
    }
}
