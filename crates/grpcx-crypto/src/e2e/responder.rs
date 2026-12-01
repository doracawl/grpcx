//! The responder (identity holder) side of the handshake.

use super::pairing::PairingOffer;
use super::proof::DeviceProof;
use super::schedule::{
    HandshakeKeys, Role, Session, mac, mac_verify, open_body, pair_mac_key, seal_body, sha256,
    signed_message,
};
use super::webauthn::{RelyingParty, verify_assertion};
use super::wire::{
    BODY2_LEN, Body3, Kind3, MSG1_LEN, MSG2_LEN, MSG3, MSG3_MAX_LEN, Msg1, Msg2Header,
};
use super::{E2eError, VersionRange};
use crate::secret::Secret32;
use crate::sig_keys::Ed25519KeyPair;
use crate::{Kx, X25519, fill_random};
use alloc::vec::Vec;

/// The responder's long-lived settings.
pub struct ResponderConfig {
    /// The Ed25519 identity key.
    pub identity: Ed25519KeyPair,
    /// The versions this responder speaks.
    pub versions: VersionRange,
    /// The one pairing offer, if any; it closes when a device pairs.
    pub pairing: Option<PairingOffer>,
    /// The relying party WebAuthn proofs must be for; without it a
    /// WebAuthn proof is refused.
    pub relying_party: Option<RelyingParty>,
}

/// How a recorded device proves itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofForm {
    /// An ECDSA P-256 signature over the challenge.
    Signature,
    /// A WebAuthn assertion; carries the stored signature counter.
    WebAuthn {
        /// The last counter accepted for this credential.
        sign_count: u32,
    },
}

/// A device as the device table records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKey {
    /// The 65-byte uncompressed P-256 public key.
    pub public_key: [u8; 65],
    /// The proof form this device must use.
    pub form: ProofForm,
}

/// A live launch as the responder keeps it.
#[derive(Debug)]
pub struct LaunchRecord {
    /// The device the launch belongs to.
    pub device_id: Vec<u8>,
    /// The id the device resumes with.
    pub resume_id: [u8; 16],
    /// The launch key.
    pub key: Secret32,
}

/// The responder's device table and launch records, owned by the
/// caller. Revoking a device removes its launches too.
pub trait Devices {
    /// The recorded key for `device_id`.
    fn device(&self, device_id: &[u8]) -> Option<DeviceKey>;
    /// The live launch with `resume_id`.
    fn launch(&self, resume_id: &[u8; 16]) -> Option<LaunchRecord>;
}

/// Who the initiator proved to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verified {
    /// A recorded device signed with its key.
    Device {
        /// Its id.
        device_id: Vec<u8>,
        /// The new WebAuthn counter to store, for WebAuthn devices.
        sign_count: Option<u32>,
    },
    /// A new device completed pairing; record it. The offer is now
    /// closed, and the device id was not in the device table when the
    /// handshake finished. A caller whose table can change between
    /// [`Devices::device`] and recording the device (several
    /// responders over one table) must still refuse an id that exists
    /// by then, rather than replace that device's key.
    Paired {
        /// The id it asked for.
        device_id: Vec<u8>,
        /// Its record.
        key: DeviceKey,
    },
    /// A device resumed a launch.
    Resumed {
        /// Its id.
        device_id: Vec<u8>,
    },
}

/// A responder that has sent message 2 and waits for message 3.
pub struct Responder {
    keys: HandshakeKeys,
    version: u16,
    pairing: bool,
    transcript: Vec<u8>,
}

/// A completed responder handshake.
#[derive(Debug)]
pub struct ResponderDone {
    /// The established session.
    pub session: Session,
    /// Who the initiator is.
    pub verified: Verified,
    /// The launch to keep for resume handshakes (new after a full or
    /// pairing handshake, the looked-up one after a resume).
    pub launch: LaunchRecord,
}

impl Responder {
    /// Process message 1; returns the state and message 2.
    ///
    /// # Errors
    /// [`E2eError::Malformed`], [`E2eError::Version`] when no version
    /// is common, [`E2eError::Mode`] for a pairing handshake with no
    /// open offer.
    pub fn accept(config: &ResponderConfig, msg1: &[u8]) -> Result<(Self, Vec<u8>), E2eError> {
        let m1 = Msg1::parse(msg1)?;
        let offer_key = config.pairing.as_ref().and_then(PairingOffer::key);
        if m1.pairing && offer_key.is_none() {
            return Err(E2eError::Mode);
        }
        let chosen = config
            .versions
            .choose(m1.versions)
            .ok_or(E2eError::Version)?;
        let (ephemeral, public) = X25519::keypair().map_err(|_| E2eError::Internal)?;
        let mut nonce = [0u8; 32];
        fill_random(&mut nonce).map_err(|_| E2eError::Internal)?;
        let hdr = Msg2Header {
            chosen,
            versions: config.versions,
            ephemeral: public.try_into().map_err(|_| E2eError::Internal)?,
            nonce,
        }
        .encode();
        let mut dh = ephemeral
            .agree(&m1.ephemeral)
            .map_err(|_| E2eError::Malformed)?;
        if dh.iter().all(|&b| b == 0) {
            return Err(E2eError::Malformed);
        }
        let psk = if m1.pairing { offer_key } else { None };
        let keys = HandshakeKeys::derive(&dh, psk, &sha256(&[msg1, &hdr]));
        super::zero(&mut dh);

        let identity = config.identity.public_key();
        let th_id = sha256(&[msg1, &hdr, &identity]);
        let sig = config
            .identity
            .sign(&signed_message(b"responder signature", &th_id));
        let th_sig = sha256(&[msg1, &hdr, &identity, &sig]);
        let finished = mac(keys.fin_r.expose(), b"finished", &th_sig);
        let mut body = [0u8; BODY2_LEN];
        body[..32].copy_from_slice(&identity);
        body[32..96].copy_from_slice(&sig);
        body[96..].copy_from_slice(&finished);

        let mut msg2 = Vec::with_capacity(MSG2_LEN);
        msg2.extend_from_slice(&hdr);
        seal_body(&keys.r2i, &hdr, &body, &mut msg2);
        let mut transcript = Vec::with_capacity(MSG1_LEN + hdr.len() + BODY2_LEN);
        transcript.extend_from_slice(msg1);
        transcript.extend_from_slice(&hdr);
        transcript.extend_from_slice(&body);
        Ok((
            Self {
                keys,
                version: chosen,
                pairing: m1.pairing,
                transcript,
            },
            msg2,
        ))
    }

    /// Process message 3: check the finished MAC, then the device's
    /// proof against the device table (or the pairing key, or the
    /// launch key).
    ///
    /// # Errors
    /// The first failed check; the handshake is then dead and nothing
    /// may be sent on it. The variants tell the responder's operator
    /// why; they must not reach the peer. A peer that learns
    /// [`E2eError::UnknownDevice`] apart from
    /// [`E2eError::BadSignature`] or [`E2eError::Mode`] can test
    /// which device ids exist, so answer every failure with one
    /// generic refusal, or just close.
    pub fn finish(
        self,
        config: &ResponderConfig,
        devices: &dyn Devices,
        msg3: &[u8],
    ) -> Result<ResponderDone, E2eError> {
        if msg3.len() > MSG3_MAX_LEN || msg3.first() != Some(&MSG3) {
            return Err(E2eError::Malformed);
        }
        let mut body = open_body(&self.keys.i2r, &[MSG3], &msg3[1..])?;
        let parsed = Body3::parse(&body)?;
        let th = |end: usize| sha256(&[&self.transcript, &body[..end]]);
        mac_verify(
            self.keys.fin_i.expose(),
            b"finished",
            &th(parsed.mac_end),
            &parsed.finished,
        )?;
        let challenge = sha256(&[&signed_message(b"initiator proof", &th(parsed.prefix_end))]);
        let th_proof = th(parsed.proof_end);
        let th_prefix = th(parsed.prefix_end);
        let (verified, resumed) = self.verify_kind(
            config,
            devices,
            parsed.kind,
            &challenge,
            &th_proof,
            &th_prefix,
        )?;
        let th_final = th(body.len());
        super::zero(&mut body);
        let done = Session::derive(&self.keys, &th_final, self.version, Role::Responder);
        let launch = match (resumed, &verified) {
            (Some(record), _) => record,
            (None, Verified::Device { device_id, .. } | Verified::Paired { device_id, .. }) => {
                LaunchRecord {
                    device_id: device_id.clone(),
                    resume_id: done.launch.resume_id,
                    key: done.launch.key,
                }
            }
            (None, Verified::Resumed { .. }) => unreachable!("a resume always has its record"),
        };
        Ok(ResponderDone {
            session: done.session,
            verified,
            launch,
        })
    }

    /// Check what message 3 claims; returns who the initiator is and,
    /// for a resume, the launch it resumed.
    fn verify_kind(
        &self,
        config: &ResponderConfig,
        devices: &dyn Devices,
        kind: Kind3,
        challenge: &[u8; 32],
        th_proof: &[u8; 32],
        th_prefix: &[u8; 32],
    ) -> Result<(Verified, Option<LaunchRecord>), E2eError> {
        Ok(match kind {
            Kind3::Full { device_id, proof } => {
                if self.pairing {
                    return Err(E2eError::Mode);
                }
                let key = devices.device(&device_id).ok_or(E2eError::UnknownDevice)?;
                let sign_count = check_proof(config, &key, &proof, challenge)?;
                (
                    Verified::Device {
                        device_id,
                        sign_count,
                    },
                    None,
                )
            }
            Kind3::Pair {
                device_id,
                public_key,
                proof,
                pair_mac,
            } => {
                let offer = config.pairing.as_ref().filter(|_| self.pairing);
                let offer = offer.ok_or(E2eError::Mode)?;
                let pairing_key = offer.key().ok_or(E2eError::Mode)?;
                let mac_key = pair_mac_key(pairing_key);
                mac_verify(mac_key.expose(), b"pair", th_proof, &pair_mac)?;
                if devices.device(&device_id).is_some() {
                    return Err(E2eError::DeviceExists);
                }
                let form = match proof {
                    DeviceProof::WebAuthn(_) => ProofForm::WebAuthn { sign_count: 0 },
                    _ => ProofForm::Signature,
                };
                let mut key = DeviceKey { public_key, form };
                if let Some(count) = check_proof(config, &key, &proof, challenge)? {
                    key.form = ProofForm::WebAuthn { sign_count: count };
                }
                if !offer.close() {
                    return Err(E2eError::Mode);
                }
                (Verified::Paired { device_id, key }, None)
            }
            Kind3::Resume {
                resume_id,
                resume_mac,
            } => {
                if self.pairing {
                    return Err(E2eError::Mode);
                }
                let record = devices.launch(&resume_id).ok_or(E2eError::UnknownLaunch)?;
                mac_verify(record.key.expose(), b"resume", th_prefix, &resume_mac)?;
                (
                    Verified::Resumed {
                        device_id: record.device_id.clone(),
                    },
                    Some(record),
                )
            }
        })
    }
}

/// Check a device proof; returns the new WebAuthn counter for a
/// WebAuthn proof.
fn check_proof(
    config: &ResponderConfig,
    key: &DeviceKey,
    proof: &DeviceProof,
    challenge: &[u8; 32],
) -> Result<Option<u32>, E2eError> {
    match (key.form, proof) {
        (ProofForm::WebAuthn { sign_count }, DeviceProof::WebAuthn(a)) => {
            let rp = config.relying_party.as_ref().ok_or(E2eError::Mode)?;
            verify_assertion(rp, &key.public_key, challenge, a, sign_count, true)
                .map(Some)
                .map_err(E2eError::WebAuthn)
        }
        (ProofForm::Signature, DeviceProof::Raw(_) | DeviceProof::Der(_)) => proof
            .verify_signature(&key.public_key, challenge)
            .map(|()| None),
        _ => Err(E2eError::Mode),
    }
}
