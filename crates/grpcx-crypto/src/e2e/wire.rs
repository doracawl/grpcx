//! Byte layout of the three handshake messages. Every integer is big
//! endian; every message is parsed in full and trailing bytes are an
//! error.

use super::proof::DeviceProof;
use super::{E2eError, VersionRange};
use alloc::vec::Vec;

pub(crate) const MSG1: u8 = 1;
pub(crate) const MSG2: u8 = 2;
pub(crate) const MSG3: u8 = 3;
pub(crate) const MSG1_LEN: usize = 70;
pub(crate) const MSG2_HEADER_LEN: usize = 71;
/// identity (32) + signature (64) + finished (32).
pub(crate) const BODY2_LEN: usize = 128;
pub(crate) const MSG2_LEN: usize = MSG2_HEADER_LEN + BODY2_LEN + 16;
/// Upper bound on a whole message 3; larger input is refused unread.
pub(crate) const MSG3_MAX_LEN: usize = 4096;
pub(crate) const DEVICE_ID_MAX: usize = 64;

pub(crate) const KIND_FULL: u8 = 0;
pub(crate) const KIND_RESUME: u8 = 1;
pub(crate) const KIND_PAIR: u8 = 2;

/// Bounds-checked reader over a message body.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    pub(crate) fn pos(&self) -> usize {
        self.pos
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], E2eError> {
        let end = self.pos.checked_add(n).ok_or(E2eError::Malformed)?;
        let s = self.buf.get(self.pos..end).ok_or(E2eError::Malformed)?;
        self.pos = end;
        Ok(s)
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], E2eError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, E2eError> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16, E2eError> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    pub(crate) fn finish(&self) -> Result<(), E2eError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(E2eError::Malformed)
        }
    }
}

/// Message 1, initiator to responder, all in the clear.
pub(crate) struct Msg1 {
    pub(crate) versions: VersionRange,
    pub(crate) pairing: bool,
    pub(crate) ephemeral: [u8; 32],
    pub(crate) nonce: [u8; 32],
}

impl Msg1 {
    pub(crate) fn encode(&self) -> [u8; MSG1_LEN] {
        let mut out = [0u8; MSG1_LEN];
        out[0] = MSG1;
        out[1..3].copy_from_slice(&self.versions.min.to_be_bytes());
        out[3..5].copy_from_slice(&self.versions.cur.to_be_bytes());
        out[5] = u8::from(self.pairing);
        out[6..38].copy_from_slice(&self.ephemeral);
        out[38..70].copy_from_slice(&self.nonce);
        out
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, E2eError> {
        let mut r = Reader::new(bytes);
        if r.u8()? != MSG1 {
            return Err(E2eError::Malformed);
        }
        let versions = VersionRange {
            min: r.u16()?,
            cur: r.u16()?,
        };
        let pairing = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(E2eError::Malformed),
        };
        let msg = Self {
            versions,
            pairing,
            ephemeral: r.array()?,
            nonce: r.array()?,
        };
        r.finish()?;
        Ok(msg)
    }
}

/// The clear header of message 2; the rest is the sealed body.
pub(crate) struct Msg2Header {
    pub(crate) chosen: u16,
    pub(crate) versions: VersionRange,
    pub(crate) ephemeral: [u8; 32],
    pub(crate) nonce: [u8; 32],
}

impl Msg2Header {
    pub(crate) fn encode(&self) -> [u8; MSG2_HEADER_LEN] {
        let mut out = [0u8; MSG2_HEADER_LEN];
        out[0] = MSG2;
        out[1..3].copy_from_slice(&self.chosen.to_be_bytes());
        out[3..5].copy_from_slice(&self.versions.min.to_be_bytes());
        out[5..7].copy_from_slice(&self.versions.cur.to_be_bytes());
        out[7..39].copy_from_slice(&self.ephemeral);
        out[39..71].copy_from_slice(&self.nonce);
        out
    }

    pub(crate) fn parse(header: &[u8]) -> Result<Self, E2eError> {
        let mut r = Reader::new(header);
        if r.u8()? != MSG2 {
            return Err(E2eError::Malformed);
        }
        let chosen = r.u16()?;
        let versions = VersionRange {
            min: r.u16()?,
            cur: r.u16()?,
        };
        let h = Self {
            chosen,
            versions,
            ephemeral: r.array()?,
            nonce: r.array()?,
        };
        r.finish()?;
        Ok(h)
    }
}

/// What message 3's sealed body says, with the byte offsets the
/// transcript hashes are cut at.
pub(crate) struct Body3 {
    pub(crate) kind: Kind3,
    /// End of the part the initiator proof (or resume MAC) covers.
    pub(crate) prefix_end: usize,
    /// End of the part the pairing MAC covers (after the proof).
    pub(crate) proof_end: usize,
    /// End of the part the finished MAC covers.
    pub(crate) mac_end: usize,
    pub(crate) finished: [u8; 32],
}

pub(crate) enum Kind3 {
    Full {
        device_id: Vec<u8>,
        proof: DeviceProof,
    },
    Pair {
        device_id: Vec<u8>,
        public_key: [u8; 65],
        proof: DeviceProof,
        pair_mac: [u8; 32],
    },
    Resume {
        resume_id: [u8; 16],
        resume_mac: [u8; 32],
    },
}

fn device_id(r: &mut Reader<'_>) -> Result<Vec<u8>, E2eError> {
    let n = r.u8()? as usize;
    if n == 0 || n > DEVICE_ID_MAX {
        return Err(E2eError::Malformed);
    }
    Ok(r.take(n)?.to_vec())
}

pub(crate) fn encode_device_id(out: &mut Vec<u8>, id: &[u8]) -> Result<(), E2eError> {
    if id.is_empty() || id.len() > DEVICE_ID_MAX {
        return Err(E2eError::Malformed);
    }
    out.push(id.len() as u8);
    out.extend_from_slice(id);
    Ok(())
}

impl Body3 {
    pub(crate) fn parse(body: &[u8]) -> Result<Self, E2eError> {
        let mut r = Reader::new(body);
        let kind = r.u8()?;
        let (kind, prefix_end, proof_end) = match kind {
            KIND_FULL => {
                let device_id = device_id(&mut r)?;
                let prefix_end = r.pos();
                let proof = DeviceProof::parse(&mut r)?;
                (Kind3::Full { device_id, proof }, prefix_end, r.pos())
            }
            KIND_PAIR => {
                let device_id = device_id(&mut r)?;
                let public_key: [u8; 65] = r.array()?;
                let prefix_end = r.pos();
                let proof = DeviceProof::parse(&mut r)?;
                let proof_end = r.pos();
                let pair_mac = r.array()?;
                (
                    Kind3::Pair {
                        device_id,
                        public_key,
                        proof,
                        pair_mac,
                    },
                    prefix_end,
                    proof_end,
                )
            }
            KIND_RESUME => {
                let resume_id = r.array()?;
                let prefix_end = r.pos();
                let resume_mac = r.array()?;
                (
                    Kind3::Resume {
                        resume_id,
                        resume_mac,
                    },
                    prefix_end,
                    prefix_end,
                )
            }
            _ => return Err(E2eError::Malformed),
        };
        let mac_end = r.pos();
        let finished = r.array()?;
        r.finish()?;
        Ok(Self {
            kind,
            prefix_end,
            proof_end,
            mac_end,
            finished,
        })
    }
}
