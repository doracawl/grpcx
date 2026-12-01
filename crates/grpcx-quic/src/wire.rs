//! Free-standing packet helpers: connection ids, pseudo stream
//! ids, ACK frame construction, long/short packet building,
//! sealing, header protection and parsing.

use crate::ConnectionId;
use crate::Error;
use crate::connection::{PN_LEN, TAG_LEN};
use crate::frame::{Frame, decode_frame};
use crate::packet::{LongHeader, LongHeaderType, PacketHeader, decode_header, encode_header};
use crate::varint::read_varint;
use alloc::vec::Vec;
use grpcx_crypto::quic_handshake::QuicKeys;

/// Build an ACK frame from received-PN ranges (ascending,
/// half-open `[lo, hi)`), encoding RFC 9000 §19.3.1's
/// descending (gap, range) pairs.
pub(crate) fn ack_frame_from_ranges(ranges: &[(u64, u64)]) -> Frame {
    let last = ranges.last().expect("caller checks non-empty");
    let largest_acked = last.1 - 1;
    let first_ack_range = last.1 - 1 - last.0;
    let mut pairs: Vec<(u64, u64)> = Vec::with_capacity(ranges.len().saturating_sub(1));
    let mut smallest = last.0;
    for &(lo, hi) in ranges.iter().rev().skip(1) {
        // gap = number of unacked PNs between this range's
        // top (hi-1) and the previous range's bottom,
        // minus 2 (RFC's encoding).
        let gap = smallest - hi - 1;
        let range = (hi - 1) - lo;
        pairs.push((gap, range));
        smallest = lo;
    }
    Frame::Ack {
        largest_acked,
        ack_delay: 0,
        first_ack_range,
        ranges: pairs,
        ecn: None,
    }
}

pub(crate) fn empty_cid() -> ConnectionId {
    ConnectionId {
        bytes: [0u8; 20],
        len: 0,
    }
}

pub(crate) fn cid_from_bytes(bytes: &[u8]) -> Result<ConnectionId, Error> {
    let len = bytes.len().min(20);
    let mut out = ConnectionId {
        bytes: [0u8; 20],
        len: len as u8,
    };
    out.bytes[..len].copy_from_slice(&bytes[..len]);
    Ok(out)
}

// ============================================================
// Long-packet build using rustls's per-level keys (Handshake).
// ============================================================

pub(crate) fn build_long_packet(
    type_: LongHeaderType,
    dcid: &ConnectionId,
    scid: &ConnectionId,
    token: Option<&[u8]>,
    packet_number: u32,
    keys: &QuicKeys,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let payload_len_value = (PN_LEN as u64) + (plaintext.len() as u64) + (TAG_LEN as u64);

    let mut packet: Vec<u8> = Vec::new();
    encode_header(
        &PacketHeader::Long(LongHeader {
            type_,
            version: 0x0000_0001,
            dcid: *dcid,
            scid: *scid,
            token: token.map(|t| t.to_vec()),
            payload_len: payload_len_value,
            packet_number,
            pn_len: PN_LEN,
        }),
        &mut packet,
    )?;
    let header_len = packet.len();
    let pn_offset = header_len - PN_LEN as usize;

    packet.extend_from_slice(plaintext);
    packet.extend_from_slice(&[0u8; TAG_LEN]);
    let aad = packet[..header_len].to_vec();
    let payload_slice = &mut packet[header_len..];
    let _written = keys
        .local_encrypt(packet_number as u64, &aad, payload_slice, plaintext.len())
        .map_err(|_| Error::BadCrypto)?;

    // Header protection: sample 16 bytes at pn_offset + 4.
    apply_hp_with_keys(&mut packet, pn_offset, PN_LEN as usize, keys, true)?;
    Ok(packet)
}

/// Start a Short-header packet: first byte + DCID + a
/// 4-byte packet-number placeholder (patched by
/// [`seal_short_packet`] once the number is allocated).
/// Frames encode DIRECTLY into the returned buffer after
/// `header_len` — v1.9: the separate `plaintext` staging
/// vec cost one alloc + one full payload memmove per
/// packet (~9 KiB at the loopback budget).
pub(crate) fn begin_short_packet(dcid: &ConnectionId, capacity_hint: usize) -> (Vec<u8>, usize) {
    // First byte for Short header: 0|1|spin(0)|0|0|key_phase(0)|pn_len-1
    let first_byte = 0b0100_0000 | (PN_LEN - 1);
    let mut packet: Vec<u8> =
        Vec::with_capacity(1 + dcid.len as usize + PN_LEN as usize + capacity_hint + TAG_LEN);
    packet.push(first_byte);
    packet.extend_from_slice(&dcid.bytes[..dcid.len as usize]);
    packet.extend_from_slice(&[0u8; PN_LEN as usize]);
    let header_len = packet.len();
    (packet, header_len)
}

/// Patch the packet number, AEAD-seal the payload in place
/// (header = AAD, borrowed via `split_at_mut` — no owned
/// AAD copy), and apply header protection.
pub(crate) fn seal_short_packet(
    packet: &mut Vec<u8>,
    header_len: usize,
    packet_number: u32,
    keys: &QuicKeys,
) -> Result<(), Error> {
    let pn_offset = header_len - PN_LEN as usize;
    packet[pn_offset..header_len].copy_from_slice(&packet_number.to_be_bytes());
    let plaintext_len = packet.len() - header_len;
    packet.extend_from_slice(&[0u8; TAG_LEN]);

    let (aad, payload_slice) = packet.split_at_mut(header_len);
    keys.local_encrypt(packet_number as u64, aad, payload_slice, plaintext_len)
        .map_err(|_| Error::BadCrypto)?;

    apply_hp_with_keys(packet, pn_offset, PN_LEN as usize, keys, false)?;
    Ok(())
}

pub(crate) fn apply_hp_with_keys(
    packet: &mut [u8],
    pn_offset: usize,
    pn_len: usize,
    keys: &QuicKeys,
    _is_long: bool,
) -> Result<(), Error> {
    let sample_start = pn_offset + 4;
    let sample_end = sample_start + keys.sample_len();
    if packet.len() < sample_end {
        return Err(Error::BadCrypto);
    }
    // Split the packet into the `first` byte, the PN bytes, and the
    // sample slice — without aliasing.
    let (head, tail) = packet.split_at_mut(pn_offset);
    let (pn_slot, rest) = tail.split_at_mut(pn_len);
    let sample = &rest[4 - pn_len..4 - pn_len + keys.sample_len()];
    let sample_owned = sample.to_vec();
    keys.local_protect_header(&sample_owned, &mut head[0], pn_slot)
        .map_err(|_| Error::BadCrypto)
}

pub(crate) fn remove_hp_with_keys(
    packet: &mut [u8],
    pn_offset: usize,
    keys: &QuicKeys,
) -> Result<u8, Error> {
    let sample_start = pn_offset + 4;
    let sample_end = sample_start + keys.sample_len();
    if packet.len() < sample_end {
        return Err(Error::BadCrypto);
    }
    let sample: Vec<u8> = packet[sample_start..sample_end].to_vec();
    // We can't know `pn_len` until after the first byte is
    // unmasked. rustls's HP API wants the PN-bytes slice up front
    // and XORs every byte in it. The standard QUIC trick: pass
    // the full 4-byte slot, then restore the bytes past the true
    // `pn_len` (they were XOR-corrupted but they're really part
    // of the protected payload, not the PN).
    let mut pn_slot_orig = [0u8; 4];
    pn_slot_orig.copy_from_slice(&packet[pn_offset..pn_offset + 4]);
    {
        let (head, tail) = packet.split_at_mut(pn_offset);
        let pn_slot = &mut tail[..4];
        keys.remote_unprotect_header(&sample, &mut head[0], pn_slot)
            .map_err(|_| Error::BadCrypto)?;
    }
    let pn_len = (packet[0] & 0x03) + 1;
    // Restore over-XOR'd bytes past the true PN length.
    let start = pn_offset + pn_len as usize;
    let end = pn_offset + 4;
    packet[start..end].copy_from_slice(&pn_slot_orig[pn_len as usize..4]);
    Ok(pn_len)
}

/// Remove protection from one Handshake-level long packet
/// in place. Bytes past its length field (a coalesced
/// follower) are left untouched. Returns the header with the
/// full packet number (expanded against `largest`, RFC 9000
/// §A.3) and the decoded frames.
pub(crate) fn parse_long_packet(
    packet: &mut [u8],
    keys: &QuicKeys,
    largest: Option<u64>,
) -> Result<(LongHeader, Vec<Frame>), Error> {
    let (pn_offset, payload_len) = locate_long_pn_offset(packet)?;
    let end = pn_offset
        .checked_add(payload_len)
        .filter(|&e| e <= packet.len())
        .ok_or(Error::BadPacket)?;
    let packet = &mut packet[..end];
    let pn_len = remove_hp_with_keys(packet, pn_offset, keys)? as usize;
    if payload_len < pn_len + TAG_LEN {
        return Err(Error::BadPacket);
    }
    let (header, header_len) = decode_header(packet, 0)?;
    let mut long = match header {
        PacketHeader::Long(h) => h,
        _ => return Err(Error::BadPacket),
    };
    let pn = decode_packet_number(largest, long.packet_number as u64, pn_len);
    long.packet_number = pn as u32;
    let aad = packet[..header_len].to_vec();
    let payload_slice = &mut packet[header_len..];
    let plaintext_len = keys
        .remote_decrypt(pn, &aad, payload_slice)
        .map_err(|_| Error::BadCrypto)?;
    let mut cursor: &[u8] = &payload_slice[..plaintext_len];
    let mut frames = Vec::new();
    while !cursor.is_empty() {
        frames.push(decode_frame(&mut cursor)?);
    }
    Ok((long, frames))
}

/// RFC 9000 §A.3: expand a `pn_len`-byte truncated packet
/// number to the full value closest to `largest + 1`.
pub(crate) fn decode_packet_number(largest: Option<u64>, truncated: u64, pn_len: usize) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let win: u64 = 1 << (pn_len * 8);
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + hwin <= expected && candidate < (1u64 << 62) - win {
        candidate + win
    } else if candidate > expected + hwin && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// Wire length of the first packet in a datagram: a long
/// header packet ends at its length field, a short header
/// packet runs to the end of the datagram.
pub(crate) fn first_packet_len(datagram: &[u8]) -> Result<usize, Error> {
    if datagram[0] & 0x80 == 0 {
        return Ok(datagram.len());
    }
    let (pn_offset, payload_len) = locate_long_pn_offset(datagram)?;
    pn_offset
        .checked_add(payload_len)
        .filter(|&e| e <= datagram.len())
        .ok_or(Error::BadPacket)
}

/// Remove header protection + decrypt a short-header
/// packet in place. Returns `(header_len, plaintext_len,
/// packet_number)` — the decrypted frame bytes live at
/// `packet[header_len..header_len + plaintext_len]`.
pub(crate) fn decrypt_short_packet(
    packet: &mut [u8],
    our_cid: &ConnectionId,
    keys: &QuicKeys,
    largest: Option<u64>,
) -> Result<(usize, usize, u64), Error> {
    let dcid_len = our_cid.len as usize;
    let pn_offset = 1 + dcid_len;
    let pn_len = remove_hp_with_keys(packet, pn_offset, keys)? as usize;
    let pn_bytes_slice = &packet[pn_offset..pn_offset + pn_len];
    let mut pn_pad = [0u8; 4];
    pn_pad[4 - pn_len..].copy_from_slice(pn_bytes_slice);
    let pn = decode_packet_number(largest, u32::from_be_bytes(pn_pad) as u64, pn_len);
    let header_len = pn_offset + pn_len;
    let aad = packet[..header_len].to_vec();
    let payload_slice = &mut packet[header_len..];
    let plaintext_len = keys
        .remote_decrypt(pn, &aad, payload_slice)
        .map_err(|_| Error::BadCrypto)?;
    Ok((header_len, plaintext_len, pn))
}

/// Offset of the packet-number field of a long-header packet,
/// and the value of its length field.
pub(crate) fn locate_long_pn_offset(packet: &[u8]) -> Result<(usize, usize), Error> {
    if packet.is_empty() {
        return Err(Error::BadPacket);
    }
    // Long header: first(1) + version(4) + dcid_len(1) + dcid +
    // scid_len(1) + scid + [if Initial: token_len varint + token] +
    // payload_len varint
    let mut idx = 1 + 4;
    if packet.len() <= idx {
        return Err(Error::BadPacket);
    }
    let dcid_len = packet[idx] as usize;
    idx += 1 + dcid_len;
    if packet.len() <= idx {
        return Err(Error::BadPacket);
    }
    let scid_len = packet[idx] as usize;
    idx += 1 + scid_len;
    if packet.len() <= idx {
        return Err(Error::BadPacket);
    }
    // The Long header type bits (4-5 of first byte) tell us if it's Initial.
    let type_bits = (packet[0] >> 4) & 0x03;
    let is_initial = type_bits == 0b00;
    let mut cursor: &[u8] = &packet[idx..];
    if is_initial {
        let token_len = read_varint(&mut cursor)? as usize;
        if cursor.len() < token_len {
            return Err(Error::BadPacket);
        }
        cursor = &cursor[token_len..];
    }
    let payload_len = read_varint(&mut cursor)?;
    let payload_len = usize::try_from(payload_len).map_err(|_| Error::BadPacket)?;
    Ok((packet.len() - cursor.len(), payload_len))
}

/// Peek the unprotected long-header fields (version, DCIDs, etc.)
/// without touching the HP-protected first-byte / PN bits.
pub(crate) fn peek_long_header(packet: &[u8]) -> Result<(LongHeader, usize), Error> {
    decode_header(packet, 0).and_then(|(h, len)| match h {
        PacketHeader::Long(l) => Ok((l, len)),
        _ => Err(Error::BadPacket),
    })
}

#[cfg(test)]
mod pn_tests {
    use super::*;

    #[test]
    fn packet_number_expansion() {
        // RFC 9000 §A.3 example
        assert_eq!(
            decode_packet_number(Some(0xa82f_30ea), 0x9b32, 2),
            0xa82f_9b32
        );
        // first packets of a level
        assert_eq!(decode_packet_number(None, 0, 1), 0);
        assert_eq!(decode_packet_number(None, 1, 1), 1);
        // one-byte numbers past 255 wrap forward, and a late
        // packet just below the window maps back
        assert_eq!(decode_packet_number(Some(255), 0x00, 1), 256);
        assert_eq!(decode_packet_number(Some(300), 0xff, 1), 255);
        assert_eq!(decode_packet_number(Some(1000), 0xe9, 1), 1001);
        // four-byte numbers are taken as sent
        assert_eq!(decode_packet_number(Some(7), 0x1234_5678, 4), 0x1234_5678);
        // never past 2^62 - 1
        let top = (1u64 << 62) - 1;
        assert!(decode_packet_number(Some(top - 1), 0xff, 1) <= top);
    }

    #[test]
    fn hostile_length_fields_do_not_panic() {
        assert!(first_packet_len(&[0x40, 1, 2, 3]).is_ok());
        // long header whose length field overruns the datagram
        let mut p = vec![0xc0, 0, 0, 0, 1, 0, 0, 0, 0x44, 0xd0];
        p.extend_from_slice(&[0; 20]);
        assert_eq!(first_packet_len(&p), Err(Error::BadPacket));
        // length field past usize on any platform
        let p = [
            0xe0, 0, 0, 0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert!(first_packet_len(&p).is_err());
        assert!(locate_long_pn_offset(&[0xc0, 0, 0, 0, 1, 30, 1]).is_err());
    }
}
