//! Free-standing packet helpers: connection ids, pseudo stream
//! ids, ACK frame construction, long/short packet building,
//! sealing, header protection and parsing.

use crate::ConnectionId;
use crate::Error;
use crate::connection::{PN_LEN, TAG_LEN};
use crate::frame::{Frame, decode_frame};
use crate::initial::{Side, build_initial_packet_with_initial_dcid};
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
    let len = bytes.len().min(8);
    let mut out = ConnectionId {
        bytes: [0u8; 20],
        len: len as u8,
    };
    out.bytes[..len].copy_from_slice(&bytes[..len]);
    Ok(out)
}

/// Deterministic 8-byte derivation from a seed string + 24-bit
/// tag — used to bootstrap CIDs in the loopback test where we want
/// repeatable bytes without a random source.
pub(crate) fn hash_bytes(seed: &[u8], tag: u32) -> [u8; 8] {
    // FNV-1a 64-bit — small, no deps, plenty for non-cryptographic
    // ID generation.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (tag as u64);
    for &b in seed {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h.to_be_bytes()
}

// Pseudo stream IDs that we use internally to queue CRYPTO bytes
// per level. Picked outside the RFC 9000 stream-id range
// (u62) so they can't collide with real stream IDs.
pub(crate) fn pseudo_stream_id_initial_crypto() -> u64 {
    u64::MAX
}
pub(crate) fn pseudo_stream_id_handshake_crypto() -> u64 {
    u64::MAX - 1
}
pub(crate) fn is_pseudo_stream(id: u64) -> bool {
    id >= u64::MAX - 1
}

// ============================================================
// Helper: build an Initial packet with a caller-chosen CRYPTO
// offset. Wraps `initial::build_initial_packet` (which always
// uses offset 0).
// ============================================================

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_initial_with_offset(
    dcid: &ConnectionId,
    scid: &ConnectionId,
    token: &[u8],
    packet_number: u32,
    crypto_bytes: &[u8],
    crypto_offset: u64,
    side: Side,
    initial_dcid_for_keys: &[u8],
    padded_to: usize,
) -> Result<Vec<u8>, Error> {
    if crypto_offset == 0 {
        return build_initial_packet_with_initial_dcid(
            dcid,
            scid,
            token,
            packet_number,
            crypto_bytes,
            side,
            padded_to,
            initial_dcid_for_keys,
        );
    }
    // Multi-Initial-packet flows aren't exercised by v0.6 loopback.
    Err(Error::BadFrame)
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

pub(crate) fn parse_long_packet(
    packet: &mut [u8],
    keys: &QuicKeys,
) -> Result<(LongHeader, Vec<Frame>), Error> {
    let pn_offset = locate_long_pn_offset(packet)?;
    let pn_len = remove_hp_with_keys(packet, pn_offset, keys)? as usize;
    let (header, header_len) = decode_header(packet, 0)?;
    debug_assert_eq!(header_len, pn_offset + pn_len);
    let long = match header {
        PacketHeader::Long(h) => h,
        _ => return Err(Error::BadPacket),
    };
    let payload_total = long.payload_len as usize - pn_len;
    let aad = packet[..header_len].to_vec();
    let payload_slice = &mut packet[header_len..header_len + payload_total];
    let plaintext_len = keys
        .remote_decrypt(long.packet_number as u64, &aad, payload_slice)
        .map_err(|_| Error::BadCrypto)?;
    let mut cursor: &[u8] = &payload_slice[..plaintext_len];
    let mut frames = Vec::new();
    while !cursor.is_empty() {
        frames.push(decode_frame(&mut cursor)?);
    }
    Ok((long, frames))
}

/// Remove header protection + decrypt a short-header
/// packet in place. Returns `(header_len, plaintext_len,
/// packet_number)` — the decrypted frame bytes live at
/// `packet[header_len..header_len + plaintext_len]`.
pub(crate) fn decrypt_short_packet(
    packet: &mut [u8],
    our_cid: &ConnectionId,
    keys: &QuicKeys,
) -> Result<(usize, usize, u64), Error> {
    let dcid_len = our_cid.len as usize;
    let pn_offset = 1 + dcid_len;
    let pn_len = remove_hp_with_keys(packet, pn_offset, keys)? as usize;
    let pn_bytes_slice = &packet[pn_offset..pn_offset + pn_len];
    let mut pn_pad = [0u8; 4];
    pn_pad[4 - pn_len..].copy_from_slice(pn_bytes_slice);
    let pn = u32::from_be_bytes(pn_pad);
    let header_len = pn_offset + pn_len;
    let aad = packet[..header_len].to_vec();
    let payload_slice = &mut packet[header_len..];
    let plaintext_len = keys
        .remote_decrypt(pn as u64, &aad, payload_slice)
        .map_err(|_| Error::BadCrypto)?;
    Ok((header_len, plaintext_len, pn as u64))
}

pub(crate) fn locate_long_pn_offset(packet: &[u8]) -> Result<usize, Error> {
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
    let _payload_len = read_varint(&mut cursor)?;
    Ok(packet.len() - cursor.len())
}

/// Peek the unprotected long-header fields (version, DCIDs, etc.)
/// without touching the HP-protected first-byte / PN bits.
pub(crate) fn peek_long_header(packet: &[u8]) -> Result<(LongHeader, usize), Error> {
    decode_header(packet, 0).and_then(|(h, len)| match h {
        PacketHeader::Long(l) => Ok((l, len)),
        _ => Err(Error::BadPacket),
    })
}
