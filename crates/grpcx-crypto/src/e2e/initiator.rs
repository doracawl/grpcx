//! The initiator (device) side of the handshake.

use super::proof::DeviceProof;
use super::schedule::{
    HandshakeKeys, LaunchTicket, Role, Session, mac, open_body, pair_mac_key, seal_body, sha256,
    signed_message,
};
use super::wire::{
    BODY2_LEN, KIND_FULL, KIND_PAIR, KIND_RESUME, MSG2_HEADER_LEN, MSG2_LEN, MSG3, Msg1,
    Msg2Header, encode_device_id,
};
use super::{E2eError, VersionRange};
use crate::secret::Secret32;
use crate::{Ed25519, Kx, X25519, fill_random};
use alloc::vec::Vec;

/// How this handshake authenticates the device.
#[derive(Debug)]
pub enum InitiatorMode {
    /// Cold start: the device key signs the transcript.
    Full {
        /// The device id the responder knows this device by.
        device_id: Vec<u8>,
    },
    /// First contact: the pairing key is mixed into the handshake
    /// secret and MACs the transcript; the device key signs it and its
    /// public key is sent for the responder to record.
    Pair {
        /// The id this device asks to be recorded under.
        device_id: Vec<u8>,
        /// The device's 65-byte uncompressed P-256 public key.
        device_public: [u8; 65],
        /// The one-time pairing key from the pairing code.
        pairing_key: Secret32,
    },
    /// Reconnect within a launch: the launch key MACs the transcript;
    /// the device key is not used.
    Resume(LaunchTicket),
}

/// Everything the initiator needs to start.
#[derive(Debug)]
pub struct InitiatorConfig {
    /// The responder's Ed25519 identity public key, known in advance
    /// (from the pairing code, or recorded at pairing).
    pub responder_identity: [u8; 32],
    /// The versions this initiator speaks.
    pub versions: VersionRange,
    /// How the device authenticates.
    pub mode: InitiatorMode,
}

/// An initiator that has sent message 1 and waits for message 2.
pub struct Initiator {
    config: InitiatorConfig,
    ephemeral: X25519,
    msg1: [u8; super::wire::MSG1_LEN],
}

/// What follows a valid message 2.
pub enum AfterHello {
    /// The device key must sign [`ProofRequest::challenge`].
    NeedProof(ProofRequest),
    /// A resume handshake needs no signature and is complete.
    Done(InitiatorDone),
}

/// A handshake waiting for the device's signature.
pub struct ProofRequest {
    state: alloc::boxed::Box<Midway>,
    challenge: [u8; 32],
}

/// A completed initiator handshake.
#[derive(Debug)]
pub struct InitiatorDone {
    /// The established session.
    pub session: Session,
    /// Message 3, to send to the responder.
    pub msg3: Vec<u8>,
    /// The ticket for resume handshakes in this launch (the same
    /// ticket again after a resume).
    pub launch: LaunchTicket,
}

struct Midway {
    config: InitiatorConfig,
    keys: HandshakeKeys,
    version: u16,
    transcript: Vec<u8>,
    body: Vec<u8>,
}

impl Initiator {
    /// Start a handshake; returns the state and message 1.
    ///
    /// # Errors
    /// [`E2eError::Version`] for an empty range, [`E2eError::Internal`]
    /// if randomness fails.
    pub fn start(config: InitiatorConfig) -> Result<(Self, Vec<u8>), E2eError> {
        let v = config.versions;
        if v.min > v.cur {
            return Err(E2eError::Version);
        }
        let (ephemeral, public) = X25519::keypair().map_err(|_| E2eError::Internal)?;
        let mut nonce = [0u8; 32];
        fill_random(&mut nonce).map_err(|_| E2eError::Internal)?;
        let msg1 = Msg1 {
            versions: v,
            pairing: matches!(config.mode, InitiatorMode::Pair { .. }),
            ephemeral: public.try_into().map_err(|_| E2eError::Internal)?,
            nonce,
        }
        .encode();
        Ok((
            Self {
                config,
                ephemeral,
                msg1,
            },
            msg1.to_vec(),
        ))
    }

    /// Process message 2: check the version choice, the responder's
    /// identity, signature and finished MAC.
    ///
    /// # Errors
    /// The first failed check; the handshake is then dead.
    pub fn on_hello(self, msg2: &[u8]) -> Result<AfterHello, E2eError> {
        if msg2.len() != MSG2_LEN {
            return Err(E2eError::Malformed);
        }
        let (hdr_bytes, sealed) = msg2.split_at(MSG2_HEADER_LEN);
        let hdr = Msg2Header::parse(hdr_bytes)?;
        if self.config.versions.choose(hdr.versions) != Some(hdr.chosen) {
            return Err(E2eError::Version);
        }
        let mut dh = self
            .ephemeral
            .agree(&hdr.ephemeral)
            .map_err(|_| E2eError::Malformed)?;
        if dh.iter().all(|&b| b == 0) {
            return Err(E2eError::Malformed);
        }
        let psk = match &self.config.mode {
            InitiatorMode::Pair { pairing_key, .. } => Some(pairing_key),
            _ => None,
        };
        let th_hello = sha256(&[&self.msg1, hdr_bytes]);
        let keys = HandshakeKeys::derive(&dh, psk, &th_hello);
        super::zero(&mut dh);
        let body2 = open_body(&keys.r2i, hdr_bytes, sealed)?;
        debug_assert_eq!(body2.len(), BODY2_LEN);
        let identity: &[u8; 32] = body2[..32].try_into().expect("fixed layout");
        let sig: &[u8; 64] = body2[32..96].try_into().expect("fixed layout");
        let finished: &[u8; 32] = body2[96..].try_into().expect("fixed layout");
        if identity != &self.config.responder_identity {
            return Err(E2eError::WrongIdentity);
        }
        let th_id = sha256(&[&self.msg1, hdr_bytes, identity]);
        Ed25519::verify_fixed(
            identity,
            &signed_message(b"responder signature", &th_id),
            sig,
        )
        .map_err(|_| E2eError::BadSignature)?;
        let th_sig = sha256(&[&self.msg1, hdr_bytes, identity, sig]);
        super::schedule::mac_verify(keys.fin_r.expose(), b"finished", &th_sig, finished)?;

        let mut transcript = Vec::with_capacity(self.msg1.len() + MSG2_HEADER_LEN + BODY2_LEN);
        transcript.extend_from_slice(&self.msg1);
        transcript.extend_from_slice(hdr_bytes);
        transcript.extend_from_slice(&body2);
        let mut mid = Midway {
            config: self.config,
            keys,
            version: hdr.chosen,
            transcript,
            body: Vec::new(),
        };
        match &mid.config.mode {
            InitiatorMode::Full { device_id } => {
                mid.body.push(KIND_FULL);
                encode_device_id(&mut mid.body, device_id)?;
            }
            InitiatorMode::Pair {
                device_id,
                device_public,
                ..
            } => {
                mid.body.push(KIND_PAIR);
                encode_device_id(&mut mid.body, device_id)?;
                mid.body.extend_from_slice(device_public);
            }
            InitiatorMode::Resume(ticket) => {
                mid.body.push(KIND_RESUME);
                mid.body.extend_from_slice(&ticket.resume_id);
                let th = mid.th();
                let tag = mac(ticket.key.expose(), b"resume", &th);
                mid.body.extend_from_slice(&tag);
                return mid.finish().map(AfterHello::Done);
            }
        }
        let challenge = sha256(&[&signed_message(b"initiator proof", &mid.th())]);
        Ok(AfterHello::NeedProof(ProofRequest {
            state: alloc::boxed::Box::new(mid),
            challenge,
        }))
    }
}

impl ProofRequest {
    /// The 32 bytes the device key signs (ECDSA P-256 with SHA-256
    /// over these bytes), or the WebAuthn challenge.
    pub fn challenge(&self) -> &[u8; 32] {
        &self.challenge
    }

    /// Finish with the device's proof; returns the session and
    /// message 3.
    ///
    /// # Errors
    /// [`E2eError::Malformed`] for a proof that does not fit the
    /// message layout.
    pub fn finish(self, proof: DeviceProof) -> Result<InitiatorDone, E2eError> {
        let mut mid = *self.state;
        proof.encode(&mut mid.body)?;
        if let InitiatorMode::Pair { pairing_key, .. } = &mid.config.mode {
            let tag = mac(pair_mac_key(pairing_key).expose(), b"pair", &mid.th());
            mid.body.extend_from_slice(&tag);
        }
        mid.finish()
    }

    /// Finish by calling `sign` with the challenge — the device-key
    /// callback form of [`Self::finish`].
    ///
    /// # Errors
    /// The callback's error, or [`Self::finish`]'s.
    pub fn finish_with<E, F>(self, sign: F) -> Result<InitiatorDone, E>
    where
        F: FnOnce(&[u8; 32]) -> Result<DeviceProof, E>,
        E: From<E2eError>,
    {
        let proof = sign(&self.challenge)?;
        self.finish(proof).map_err(E::from)
    }
}

impl Midway {
    fn th(&self) -> [u8; 32] {
        sha256(&[&self.transcript, &self.body])
    }

    fn finish(mut self) -> Result<InitiatorDone, E2eError> {
        let tag = mac(self.keys.fin_i.expose(), b"finished", &self.th());
        self.body.extend_from_slice(&tag);
        let th_final = self.th();
        let mut msg3 = Vec::with_capacity(1 + self.body.len() + 16);
        msg3.push(MSG3);
        seal_body(&self.keys.i2r, &[MSG3], &self.body, &mut msg3);
        super::zero(&mut self.body);
        let done = Session::derive(&self.keys, &th_final, self.version, Role::Initiator);
        let launch = match self.config.mode {
            InitiatorMode::Resume(ticket) => ticket,
            _ => done.launch,
        };
        Ok(InitiatorDone {
            session: done.session,
            msg3,
            launch,
        })
    }
}
