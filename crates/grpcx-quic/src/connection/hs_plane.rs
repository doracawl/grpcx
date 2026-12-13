//! The handshake planes (Initial and Handshake levels) and
//! CRYPTO routing for all three levels.
//!
//! Outbound CRYPTO bytes are kept per level and cut into
//! packets of at most [`CRYPTO_CHUNK`] bytes; a timer resend
//! re-emits the whole log from offset 0 (the receiver trims
//! what it already has). Inbound packets at each level are
//! acknowledged, and their truncated packet numbers expanded
//! against the largest one seen at that level.

use super::{Connection, MAX_CRYPTO_BUFFER, MAX_CRYPTO_PARKED};
use crate::Error;
use crate::frame::{Frame, decode_frame, encode_frame};
use crate::initial::{Side, open_initial, seal_initial};
use crate::packet::{LongHeader, LongHeaderType};
use crate::stream_state::{crypto_accept, merge_span};
use crate::varint::MAX_VARINT;
use crate::wire::{ack_frame_from_ranges, build_long_packet, parse_long_packet, peek_long_header};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use grpcx_crypto::CertRejected;
use grpcx_crypto::quic_handshake::QuicSpace;

/// CRYPTO bytes per handshake-plane packet: keeps every
/// datagram under the 1200-byte floor with header, ACK and tag.
pub(super) const CRYPTO_CHUNK: usize = 1100;
/// Received packet-number ranges kept per level for ACKs; a
/// handshake exchanges a handful of packets.
const MAX_RX_RANGES: usize = 16;
/// RFC 9000 §14.1: datagrams carrying ack-eliciting Initial
/// packets are padded to at least this size.
const INITIAL_DATAGRAM_MIN: usize = 1200;

/// Encryption levels in TLS order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Level {
    Initial = 0,
    Handshake = 1,
    OneRtt = 2,
}

/// CRYPTO send and receive state for one encryption level,
/// plus the received packet numbers of the handshake planes.
#[derive(Default)]
pub(super) struct CryptoLevel {
    /// Next outbound packet number (handshake planes).
    pub(super) pn: u32,
    /// Every CRYPTO byte sent at this level, from offset 0.
    pub(super) log: Vec<u8>,
    /// `log[..sent]` has been put on the wire at least once.
    pub(super) sent: usize,
    pub(super) resend: bool,
    pub(super) rx_offset: u64,
    pub(super) oob: BTreeMap<u64, Vec<u8>>,
    pub(super) rx_ranges: Vec<(u64, u64)>,
    pub(super) ack_owed: bool,
}

impl CryptoLevel {
    fn largest_rx(&self) -> Option<u64> {
        self.rx_ranges.last().map(|r| r.1 - 1)
    }

    fn note_rx(&mut self, pn: u64, ack_eliciting: bool) {
        merge_span(&mut self.rx_ranges, pn, pn + 1);
        if self.rx_ranges.len() > MAX_RX_RANGES {
            self.rx_ranges.remove(0);
        }
        self.ack_owed |= ack_eliciting;
    }

    /// Drop everything once the level's keys are discarded.
    pub(super) fn discard(&mut self) {
        let pn = self.pn;
        *self = CryptoLevel::default();
        self.pn = pn;
    }
}

impl Connection {
    /// The reason the client TLS config's certificate verifier gave
    /// for refusing the server's chain, once the handshake has
    /// failed with [`Error::BadCrypto`] because of it.
    pub fn cert_rejection(&self) -> Option<&CertRejected> {
        self.endpoint.cert_rejection()
    }

    /// Queue TLS output at the level TLS is writing at.
    pub(super) fn send_crypto(&mut self, bytes: &[u8]) {
        match self.tls_tx_level {
            Level::OneRtt => {
                let lv = &mut self.crypto[Level::OneRtt as usize];
                let offset = lv.log.len() as u64;
                lv.log.extend_from_slice(bytes);
                self.pending_ctrl.push(Frame::Crypto {
                    offset,
                    data: bytes.to_vec(),
                });
            }
            level => self.crypto[level as usize].log.extend_from_slice(bytes),
        }
    }

    /// Build the handshake-plane datagrams owed now: unsent
    /// or timer-resent CRYPTO bytes, and owed ACKs.
    pub(super) fn build_hs_datagrams(&mut self, out: &mut Vec<Vec<u8>>) -> Result<(), Error> {
        if self.handshake_confirmed {
            return Ok(());
        }
        self.build_level_datagrams(Level::Initial, out)?;
        if self.handshake_keys.is_some() {
            self.build_level_datagrams(Level::Handshake, out)?;
        }
        Ok(())
    }

    fn build_level_datagrams(&mut self, level: Level, out: &mut Vec<Vec<u8>>) -> Result<(), Error> {
        let lv = &mut self.crypto[level as usize];
        let from = if core::mem::take(&mut lv.resend) {
            0
        } else {
            lv.sent
        };
        let to = lv.log.len();
        lv.sent = to;
        let mut offset = from;
        let mut sent_crypto = false;
        while offset < to || self.crypto[level as usize].ack_owed {
            let lv = &mut self.crypto[level as usize];
            let mut plaintext = Vec::new();
            if core::mem::take(&mut lv.ack_owed) && !lv.rx_ranges.is_empty() {
                encode_frame(&ack_frame_from_ranges(&lv.rx_ranges), &mut plaintext)?;
            }
            if offset < to {
                let end = (offset + CRYPTO_CHUNK).min(to);
                encode_frame(
                    &Frame::Crypto {
                        offset: offset as u64,
                        data: lv.log[offset..end].to_vec(),
                    },
                    &mut plaintext,
                )?;
                offset = end;
                sent_crypto = true;
            }
            if plaintext.is_empty() {
                break;
            }
            let pn = lv.pn;
            lv.pn += 1;
            out.push(self.seal_level(level, pn, plaintext)?);
        }
        if sent_crypto {
            self.last_hs_sent_us = self.now_us.max(1);
            if self.hs_started_us == 0 {
                self.hs_started_us = self.last_hs_sent_us;
            }
        }
        Ok(())
    }

    fn seal_level(&self, level: Level, pn: u32, plaintext: Vec<u8>) -> Result<Vec<u8>, Error> {
        if level == Level::Initial {
            return seal_initial(
                &self.peer_cid,
                &self.our_cid,
                &[],
                pn,
                plaintext,
                self.side,
                INITIAL_DATAGRAM_MIN,
                &self.initial_dcid,
            );
        }
        let keys = self.handshake_keys.as_ref().ok_or(Error::Internal)?;
        build_long_packet(
            LongHeaderType::Handshake,
            &self.peer_cid,
            &self.our_cid,
            None,
            pn,
            keys,
            &plaintext,
        )
    }

    /// Receive one long-header packet (`packet` ends where its
    /// length field says). Packets that fail to decrypt are
    /// dropped (RFC 9001 §5.5); a CONNECTION_CLOSE ends the
    /// connection.
    pub(super) fn dispatch_long_packet(&mut self, packet: &mut [u8]) -> Result<(), Error> {
        // Long-header type bits are not header-protected.
        let level = match (packet[0] >> 4) & 0x03 {
            0b00 => Level::Initial,
            0b10 => Level::Handshake,
            _ => return Ok(()),
        };
        if self.handshake_confirmed || packet.get(1..5) != Some(&[0, 0, 0, 1]) {
            return Ok(());
        }
        let largest = self.crypto[level as usize].largest_rx();
        let parsed = if level == Level::Initial {
            self.open_initial_packet(packet, largest)
        } else {
            // No handshake keys yet: the Initial carrying them
            // was lost or reordered behind this packet.
            let Some(keys) = self.handshake_keys.as_ref() else {
                return Ok(());
            };
            parse_long_packet(packet, keys, largest)
        };
        // RFC 9000 §12.2 / RFC 9001 §5.5: a packet that does not
        // parse or decrypt is dropped; the datagram goes on
        let (long, frames) = match parsed {
            Ok(p) => p,
            Err(Error::BadCrypto | Error::BadPacket) => return Ok(()),
            Err(e) => return Err(e),
        };
        // RFC 9000 §8.1: a Handshake packet only the client
        // could have sealed validates its address
        if level == Level::Handshake {
            self.guard.validated = true;
        }
        let eliciting = frames.iter().any(|f| {
            !matches!(
                f,
                Frame::Ack { .. } | Frame::Padding | Frame::ConnectionClose { .. }
            )
        });
        self.crypto[level as usize].note_rx(long.packet_number as u64, eliciting);
        for f in &frames {
            match f {
                Frame::Crypto { offset, data } => self.on_crypto(level, *offset, data)?,
                Frame::ConnectionClose { .. } => return Err(Error::ConnectionClosed),
                _ => {}
            }
        }
        Ok(())
    }

    /// Open an Initial packet. The first one that decrypts in
    /// either direction fixes the connection ids: the server
    /// adopts the client's and starts TLS with parameters that
    /// echo them; the client switches to the id the server chose.
    fn open_initial_packet(
        &mut self,
        packet: &mut [u8],
        largest: Option<u64>,
    ) -> Result<(LongHeader, Vec<Frame>), Error> {
        let (h, _) = peek_long_header(packet)?;
        let first = self.crypto[Level::Initial as usize].rx_ranges.is_empty();
        let adopt = first && self.side == Side::Server && self.initial_dcid.is_empty();
        if adopt && (h.dcid.len as usize) < 8 {
            return Err(Error::BadCrypto);
        }
        let seed = if adopt {
            h.dcid.bytes[..h.dcid.len as usize].to_vec()
        } else {
            self.initial_dcid.clone()
        };
        let sender = match self.side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        let (long, start, len) = open_initial(packet, &seed, sender, largest)?;
        let mut cursor: &[u8] = &packet[start..start + len];
        let mut frames = Vec::new();
        while !cursor.is_empty() {
            frames.push(decode_frame(&mut cursor)?);
        }
        if adopt {
            self.initial_dcid = seed;
            self.peer_cid = h.scid;
            self.start_server_tls(&h.dcid)?;
        } else if first && self.side == Side::Client {
            self.peer_cid = h.scid;
        }
        Ok((long, frames))
    }

    /// Feed one CRYPTO frame into TLS in order: duplicates are
    /// trimmed, out-of-order segments parked (bounded).
    pub(super) fn on_crypto(
        &mut self,
        level: Level,
        offset: u64,
        data: &[u8],
    ) -> Result<(), Error> {
        let lv = &mut self.crypto[level as usize];
        let end = offset.saturating_add(data.len() as u64);
        if end > MAX_VARINT || end > lv.rx_offset + MAX_CRYPTO_BUFFER {
            return Err(Error::CryptoBufferExceeded);
        }
        let mut in_order: Vec<u8> = Vec::new();
        crypto_accept(
            &mut lv.rx_offset,
            &mut lv.oob,
            offset,
            data,
            &mut in_order,
            MAX_CRYPTO_PARKED,
        )
        .map_err(|_| Error::CryptoBufferExceeded)?;
        if !in_order.is_empty() {
            let space = match level {
                Level::Initial => QuicSpace::Initial,
                Level::Handshake => QuicSpace::Handshake,
                Level::OneRtt => QuicSpace::ApplicationData,
            };
            self.endpoint
                .read_hs_in_space(&in_order, space)
                .map_err(|_| Error::BadCrypto)?;
        }
        Ok(())
    }
}
