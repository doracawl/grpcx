//! An end-to-end encrypted channel between two endpoints that talk
//! through an untrusted relay.
//!
//! The *responder* holds a long-lived Ed25519 identity key. The
//! *initiator* is a device whose ECDSA P-256 key may live in a
//! hardware store that signs on request (Secure Enclave, Android
//! Keystore, WebCrypto, a WebAuthn authenticator); it never hands the
//! private key to this module. The handshake has the SIGMA-I shape:
//! fresh X25519 keys on both sides, both identities sent only under
//! handshake encryption, each side signing the transcript and
//! confirming it with a MAC. A completed full handshake also yields a
//! *launch key* that lets the same initiator reconnect without its
//! device key (a resume handshake); every handshake, resumed or not,
//! derives its traffic keys from fresh ephemeral keys.
//!
//! The exact message layout, what each signature and MAC covers and
//! the key schedule are in `E2E.md` beside this crate's manifest.
//!
//! The module is sans-IO: callers move the handshake messages and
//! records over whatever transport they have, and frame records
//! themselves.

mod initiator;
pub(crate) mod json;
mod pairing;
mod proof;
mod record;
mod responder;
mod schedule;
mod stream_ids;
mod webauthn;
pub(crate) mod wire;

pub use initiator::{
    AfterHello, Initiator, InitiatorConfig, InitiatorDone, InitiatorMode, ProofRequest,
};
pub use pairing::PairingOffer;
pub use proof::DeviceProof;
pub use record::{
    MAX_RECORD_AGE, OPENER_KEY_GRACE, RECORD_HEADER_LEN, RECORD_OVERHEAD, RECORDS_PER_KEY,
    RecordOpener, RecordSealer,
};
pub use responder::{
    DeviceKey, Devices, LaunchRecord, ProofForm, Responder, ResponderConfig, ResponderDone,
    Verified,
};
pub use schedule::{LaunchTicket, Role, Session};
pub use stream_ids::OPENER_WINDOW;
pub use webauthn::{RelyingParty, WebAuthnAssertion, WebAuthnError, verify_assertion};

pub use crate::secret::Secret32;

/// Inclusive range of protocol versions an endpoint accepts.
///
/// Every version shares the message layout this module implements;
/// the negotiated number is bound into the transcript and reported to
/// both sides so the application can gate its own features on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionRange {
    /// Lowest version accepted.
    pub min: u16,
    /// Highest (current) version.
    pub cur: u16,
}

impl VersionRange {
    /// The highest version both ranges contain, if any.
    pub fn choose(self, peer: VersionRange) -> Option<u16> {
        let v = self.cur.min(peer.cur);
        (self.min <= self.cur && peer.min <= peer.cur && v >= self.min.max(peer.min)).then_some(v)
    }
}

/// Why a handshake step or a record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E2eError {
    /// A message or record did not parse.
    Malformed,
    /// No common protocol version, or the peer's choice is not the
    /// highest common one (a downgrade).
    Version,
    /// The responder's identity key is not the one the initiator
    /// expected.
    WrongIdentity,
    /// A transcript signature did not verify.
    BadSignature,
    /// A finished, pairing or resume MAC did not verify.
    BadMac,
    /// Handshake decryption failed (tampered or wrong keys).
    Decrypt,
    /// The handshake kind does not fit this endpoint's state (pairing
    /// without a pairing key, a pairing proof outside pairing, a proof
    /// form the device record does not allow).
    Mode,
    /// The device id is not in the device table.
    UnknownDevice,
    /// A pairing handshake asked for a device id already in the
    /// device table.
    DeviceExists,
    /// The resume id is not a live launch.
    UnknownLaunch,
    /// A WebAuthn assertion failed a check.
    WebAuthn(WebAuthnError),
    /// A record counter did not increase, or jumped more than one key
    /// generation ahead.
    Replay,
    /// A record failed authentication.
    BadRecord,
    /// The counter space, or a direction's stream ids, are used up;
    /// start a new session.
    Exhausted,
    /// The stream has ended: its end-of-stream record was sealed or
    /// opened.
    Ended,
    /// The stream id was used before in this direction: for a sealer,
    /// it is not above every id already handed one; for an opener, it
    /// was opened before or lies below the opener's window.
    StreamInUse,
    /// The randomness source or a primitive failed.
    Internal,
}

/// Fixed prefix of every key-schedule and signature label.
pub(crate) const LABEL_PREFIX: &[u8] = b"grpcx-e2e/1 ";

/// Overwrite `bytes` with zeros.
pub(crate) fn zero(bytes: &mut [u8]) {
    crate::secret::zero(bytes);
}
