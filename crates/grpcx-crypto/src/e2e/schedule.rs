//! Transcript hashing and the key schedule. Every derivation is
//! HKDF-SHA256 with info `"grpcx-e2e/1 " || label || 0x00 || context`.

use super::record::{RecordOpener, RecordSealer};
use super::stream_ids::OpenedIds;
use super::{E2eError, LABEL_PREFIX, zero};
use crate::secret::Secret32;
use crate::{Aead, ChaCha20Poly1305, Hash, Hkdf, Hmac, Sha256};
use alloc::vec::Vec;

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

fn info(label: &[u8], context: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(LABEL_PREFIX.len() + label.len() + 1 + context.len());
    v.extend_from_slice(LABEL_PREFIX);
    v.extend_from_slice(label);
    v.push(0);
    v.extend_from_slice(context);
    v
}

/// HKDF-Expand of a 32-byte pseudo-random key under a labelled info.
pub(crate) fn expand(prk: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::from_prk(prk)
        .expand(&info(label, context), out)
        .expect("output of at most 32 bytes is within the HKDF limit");
}

pub(crate) fn expand32(prk: &[u8; 32], label: &[u8], context: &[u8]) -> Secret32 {
    let mut s = Secret32::from_bytes([0u8; 32]);
    expand(prk, label, context, s.expose_mut());
    s
}

/// HMAC-SHA256 of `data` under `key`, with the labelled prefix.
pub(crate) fn mac(key: &[u8; 32], label: &[u8], data: &[u8; 32]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new(key);
    m.update(&info(label, data));
    let mut out = [0u8; 32];
    m.sign(&mut out);
    out
}

pub(crate) fn mac_verify(
    key: &[u8; 32],
    label: &[u8],
    data: &[u8; 32],
    tag: &[u8; 32],
) -> Result<(), E2eError> {
    let mut m = Hmac::<Sha256>::new(key);
    m.update(&info(label, data));
    m.verify(tag).map_err(|_| E2eError::BadMac)
}

/// The message a signer signs over a transcript hash.
pub(crate) fn signed_message(label: &[u8], th: &[u8; 32]) -> Vec<u8> {
    info(label, th)
}

/// Keys of the handshake itself, from the ephemeral shared secret
/// (and the pairing key when pairing).
pub(crate) struct HandshakeKeys {
    pub(crate) secret: Secret32,
    pub(crate) r2i: Secret32,
    pub(crate) i2r: Secret32,
    pub(crate) fin_r: Secret32,
    pub(crate) fin_i: Secret32,
}

impl HandshakeKeys {
    pub(crate) fn derive(dh: &[u8], psk: Option<&Secret32>, th_hello: &[u8; 32]) -> Self {
        let zeros = [0u8; 32];
        let salt = psk.map_or(&zeros, |k| k.expose());
        let mut prk = [0u8; 32];
        Hkdf::<Sha256>::extract(salt, dh)
            .expand(&info(b"handshake", &[]), &mut prk)
            .expect("32-byte output is within the HKDF limit");
        let secret = Secret32::from_bytes(prk);
        zero(&mut prk);
        let k = secret.expose();
        Self {
            r2i: expand32(k, b"hs r2i", th_hello),
            i2r: expand32(k, b"hs i2r", th_hello),
            fin_r: expand32(k, b"finished r", th_hello),
            fin_i: expand32(k, b"finished i", th_hello),
            secret,
        }
    }
}

/// The key `pair_mac` is made with, so the pairing key is not used
/// both as the handshake's HKDF salt and directly as an HMAC key.
pub(crate) fn pair_mac_key(pairing_key: &Secret32) -> Secret32 {
    expand32(pairing_key.expose(), b"pair mac", &[])
}

/// Seal or open one handshake body; each handshake key is used for
/// exactly one message, so the nonce is all zeros.
pub(crate) fn seal_body(key: &Secret32, aad: &[u8], body: &[u8], out: &mut Vec<u8>) {
    let aead = ChaCha20Poly1305::new(key.expose()).expect("32-byte key");
    let start = out.len();
    out.extend_from_slice(body);
    out.extend_from_slice(&[0u8; 16]);
    aead.seal_in_place(&[0u8; 12], aad, &mut out[start..], body.len())
        .expect("buffer sized for the tag");
}

pub(crate) fn open_body(key: &Secret32, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, E2eError> {
    let aead = ChaCha20Poly1305::new(key.expose()).map_err(|_| E2eError::Internal)?;
    let mut buf = sealed.to_vec();
    let n = aead
        .open_in_place(&[0u8; 12], aad, &mut buf)
        .map_err(|_| E2eError::Decrypt)?;
    buf.truncate(n);
    Ok(buf)
}

/// Which end of the channel a [`Session`] belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The device that started the handshake.
    Initiator,
    /// The endpoint holding the identity key.
    Responder,
}

/// What a device keeps to resume within one launch: the resume id the
/// responder looks the launch up by, and the launch key. Held only in
/// memory; the key is zeroed on drop.
#[derive(Debug)]
pub struct LaunchTicket {
    /// Opaque id of this launch on the responder.
    pub resume_id: [u8; 16],
    /// The launch key.
    pub key: Secret32,
}

impl LaunchTicket {
    /// A second copy of the ticket (the key is copied, not shared).
    pub fn copy(&self) -> Self {
        Self {
            resume_id: self.resume_id,
            key: Secret32::from_bytes(*self.key.expose()),
        }
    }
}

/// An established channel: two direction secrets and an exporter.
#[derive(Debug)]
pub struct Session {
    version: u16,
    role: Role,
    i2r: Secret32,
    r2i: Secret32,
    exporter: Secret32,
    /// Highest stream id a sealer was handed out for.
    last_sealed: Option<u32>,
    /// Stream ids an opener was handed out for.
    opened: OpenedIds,
}

/// The secrets a completed handshake hands on.
pub(crate) struct Completed {
    pub(crate) session: Session,
    pub(crate) launch: LaunchTicket,
}

impl Session {
    /// Derive the session (and a fresh launch ticket) from the
    /// handshake secret and the hash of the whole transcript.
    pub(crate) fn derive(
        hs: &HandshakeKeys,
        th_final: &[u8; 32],
        version: u16,
        role: Role,
    ) -> Completed {
        let master = expand32(hs.secret.expose(), b"master", th_final);
        let m = master.expose();
        let mut resume_id = [0u8; 16];
        expand(m, b"resume id", &[], &mut resume_id);
        Completed {
            session: Session {
                version,
                role,
                i2r: expand32(m, b"traffic i2r", &[]),
                r2i: expand32(m, b"traffic r2i", &[]),
                exporter: expand32(m, b"exporter", &[]),
                last_sealed: None,
                opened: OpenedIds::default(),
            },
            launch: LaunchTicket {
                resume_id,
                key: expand32(m, b"launch", &[]),
            },
        }
    }

    /// The negotiated protocol version.
    pub fn version(&self) -> u16 {
        self.version
    }

    /// Which end this is.
    pub fn role(&self) -> Role {
        self.role
    }

    fn send_secret(&self) -> &Secret32 {
        match self.role {
            Role::Initiator => &self.i2r,
            Role::Responder => &self.r2i,
        }
    }

    fn recv_secret(&self) -> &Secret32 {
        match self.role {
            Role::Initiator => &self.r2i,
            Role::Responder => &self.i2r,
        }
    }

    /// A new stream this end sends on: the next stream id after every
    /// id already handed a sealer, and its sealer. Taking ids from
    /// here keeps them increasing.
    ///
    /// # Errors
    /// [`E2eError::Exhausted`] once id `u32::MAX` was handed out: this
    /// direction has no ids left, and only a new handshake (or a
    /// resume) gives fresh ones.
    pub fn next_sealer(&mut self) -> Result<(u32, RecordSealer), E2eError> {
        let id = match self.last_sealed {
            None => 0,
            Some(l) => l.checked_add(1).ok_or(E2eError::Exhausted)?,
        };
        Ok((id, self.sealer(id)?))
    }

    /// The sealer for records this end sends on `stream`, for a caller
    /// whose transport assigns the ids. Stream ids of one direction
    /// only increase, so the caller must ask for them in increasing
    /// order under the same `&mut` borrow of the session (as QUIC opens
    /// its own streams); each id gets one sealer for the session's
    /// life: a second would start the same key and counters again and
    /// reuse nonces.
    ///
    /// # Errors
    /// [`E2eError::StreamInUse`] when `stream` is not above every id a
    /// sealer was already handed out for.
    pub fn sealer(&mut self, stream: u32) -> Result<RecordSealer, E2eError> {
        if self.last_sealed.is_some_and(|l| stream <= l) {
            return Err(E2eError::StreamInUse);
        }
        self.last_sealed = Some(stream);
        Ok(RecordSealer::new(self.send_secret(), stream))
    }

    /// The opener for records the peer sends on `stream`. The peer's
    /// ids increase, but its streams may arrive out of order, so any
    /// id not opened before is accepted within [`super::OPENER_WINDOW`]
    /// ids of the highest one opened; each id gets one opener for the
    /// session's life: a second would accept the stream's records
    /// again.
    ///
    /// # Errors
    /// [`E2eError::StreamInUse`] when `stream` was opened before, or is
    /// `OPENER_WINDOW` or more below the highest id opened (whether or
    /// not it was opened).
    pub fn opener(&mut self, stream: u32) -> Result<RecordOpener, E2eError> {
        self.opened.claim(stream)?;
        Ok(RecordOpener::new(self.recv_secret(), stream))
    }

    /// Derive application keying material bound to this session.
    pub fn export(&self, label: &[u8], context: &[u8], out: &mut [u8]) {
        let ctx = sha256(&[context]);
        Hkdf::<Sha256>::from_prk(self.exporter.expose())
            .expand(&info(label, &ctx), out)
            .expect("caller asks for at most 8160 bytes");
    }

    /// A six-digit code both ends compute alike, for a person to
    /// compare on the two screens while pairing.
    pub fn confirmation_code(&self) -> u32 {
        let mut b = [0u8; 8];
        self.export(b"confirmation code", &[], &mut b);
        (u64::from_be_bytes(b) % 1_000_000) as u32
    }
}
