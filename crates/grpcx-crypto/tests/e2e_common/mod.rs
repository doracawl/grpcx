//! Shared fixtures for the end-to-end channel tests: a responder, a
//! device table, device keys and a driver that runs one handshake.

#![allow(dead_code)]

use grpcx_crypto::e2e::{
    AfterHello, DeviceKey, DeviceProof, Devices, E2eError, Initiator, InitiatorConfig,
    InitiatorDone, InitiatorMode, LaunchRecord, LaunchTicket, PairingOffer, ProofForm,
    RelyingParty, Responder, ResponderConfig, ResponderDone, Secret32, VersionRange,
    WebAuthnAssertion,
};
use grpcx_crypto::{EcdsaP256, Ed25519KeyPair, Hash, Sha256, Sig};
use std::cell::RefCell;
use std::collections::HashMap;

pub const RP_ID: &str = "app.example";
pub const ORIGIN: &str = "https://app.example";
pub const V1: VersionRange = VersionRange { min: 1, cur: 1 };

pub fn responder_config(pairing_key: Option<[u8; 32]>) -> ResponderConfig {
    ResponderConfig {
        identity: Ed25519KeyPair::from_seed(&[0x11; 32]).unwrap(),
        versions: V1,
        pairing: pairing_key.map(|k| PairingOffer::new(Secret32::from_bytes(k))),
        relying_party: Some(RelyingParty {
            rp_id: RP_ID.into(),
            origins: vec![ORIGIN.into()],
        }),
    }
}

pub fn identity_of(cfg: &ResponderConfig) -> [u8; 32] {
    cfg.identity.public_key()
}

/// A device key held in software, standing in for a hardware store.
pub struct DeviceSigner {
    pub pkcs8: Vec<u8>,
    pub public: [u8; 65],
}

impl DeviceSigner {
    pub fn new() -> Self {
        let pkcs8 = EcdsaP256::generate_pkcs8().unwrap();
        let public = EcdsaP256::public_key_of(&pkcs8).unwrap();
        Self { pkcs8, public }
    }
    pub fn raw(&self, challenge: &[u8; 32]) -> DeviceProof {
        let sig = EcdsaP256::sign(&self.pkcs8, challenge).unwrap();
        DeviceProof::Raw(sig.try_into().unwrap())
    }
    pub fn der(&self, challenge: &[u8; 32]) -> DeviceProof {
        DeviceProof::Der(EcdsaP256::sign_der(&self.pkcs8, challenge).unwrap())
    }
    /// A WebAuthn assertion as an authenticator with UP and UV would
    /// make it.
    pub fn webauthn(&self, challenge: &[u8; 32], count: u32, flags: u8) -> DeviceProof {
        let mut ad = sha256(RP_ID.as_bytes()).to_vec();
        ad.push(flags);
        ad.extend_from_slice(&count.to_be_bytes());
        let mut ch = base64_rfc4648::encode_with(challenge, base64_rfc4648::Alphabet::UrlSafe);
        while ch.ends_with('=') {
            ch.pop();
        }
        let cd = format!(
            r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"{ORIGIN}","crossOrigin":false}}"#
        )
        .into_bytes();
        let mut signed = ad.clone();
        signed.extend_from_slice(&sha256(&cd));
        let signature = EcdsaP256::sign_der(&self.pkcs8, &signed).unwrap();
        DeviceProof::WebAuthn(WebAuthnAssertion {
            authenticator_data: ad,
            client_data_json: cd,
            signature,
        })
    }
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

type Launches = HashMap<[u8; 16], (Vec<u8>, [u8; 32])>;

/// The responder's device table and launch records.
#[derive(Default)]
pub struct Table {
    pub devices: RefCell<HashMap<Vec<u8>, DeviceKey>>,
    pub launches: RefCell<Launches>,
}

impl Table {
    pub fn add_device(&self, id: &[u8], public_key: [u8; 65], form: ProofForm) {
        self.devices
            .borrow_mut()
            .insert(id.to_vec(), DeviceKey { public_key, form });
    }
    pub fn keep_launch(&self, l: &LaunchRecord) {
        self.launches
            .borrow_mut()
            .insert(l.resume_id, (l.device_id.clone(), *l.key.expose()));
    }
}

impl Devices for Table {
    fn device(&self, id: &[u8]) -> Option<DeviceKey> {
        self.devices.borrow().get(id).cloned()
    }
    fn launch(&self, resume_id: &[u8; 16]) -> Option<LaunchRecord> {
        self.launches
            .borrow()
            .get(resume_id)
            .map(|(id, k)| LaunchRecord {
                device_id: id.clone(),
                resume_id: *resume_id,
                key: Secret32::from_bytes(*k),
            })
    }
}

pub fn full(device_id: &[u8], identity: [u8; 32]) -> InitiatorConfig {
    InitiatorConfig {
        responder_identity: identity,
        versions: V1,
        mode: InitiatorMode::Full {
            device_id: device_id.to_vec(),
        },
    }
}

pub fn resume(ticket: &LaunchTicket, identity: [u8; 32]) -> InitiatorConfig {
    InitiatorConfig {
        responder_identity: identity,
        versions: V1,
        mode: InitiatorMode::Resume(ticket.copy()),
    }
}

pub fn pair(
    device_id: &[u8],
    public: [u8; 65],
    key: [u8; 32],
    identity: [u8; 32],
) -> InitiatorConfig {
    InitiatorConfig {
        responder_identity: identity,
        versions: V1,
        mode: InitiatorMode::Pair {
            device_id: device_id.to_vec(),
            device_public: public,
            pairing_key: Secret32::from_bytes(key),
        },
    }
}

/// Which message a tamper hook may rewrite.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Msg {
    One,
    Two,
    Three,
}

/// Run one handshake, letting `tamper` rewrite each message in
/// flight; returns both ends or the first error.
pub fn run(
    rcfg: &ResponderConfig,
    table: &Table,
    icfg: InitiatorConfig,
    prove: &dyn Fn(&[u8; 32]) -> DeviceProof,
    tamper: &mut dyn FnMut(Msg, &mut Vec<u8>),
) -> Result<(InitiatorDone, ResponderDone), E2eError> {
    let (init, mut m1) = Initiator::start(icfg)?;
    tamper(Msg::One, &mut m1);
    let (resp, mut m2) = Responder::accept(rcfg, &m1)?;
    tamper(Msg::Two, &mut m2);
    let mut done = match init.on_hello(&m2)? {
        AfterHello::NeedProof(req) => req.finish_with(|c| Ok::<_, E2eError>(prove(c)))?,
        AfterHello::Done(d) => d,
    };
    tamper(Msg::Three, &mut done.msg3);
    let rdone = resp.finish(rcfg, table, &done.msg3)?;
    Ok((done, rdone))
}

pub fn no_tamper(_: Msg, _: &mut Vec<u8>) {}

/// Check both directions of a session carry records.
pub fn exchange(i: &mut InitiatorDone, r: &mut ResponderDone) {
    for stream in [0u32, 1] {
        let (mut s, mut o) = (
            i.session.sealer(stream).unwrap(),
            r.session.opener(stream).unwrap(),
        );
        let mut rec = Vec::new();
        s.seal(b"from the device", &mut rec).unwrap();
        assert_eq!(o.open(&mut rec).unwrap(), b"from the device");
        let (mut s, mut o) = (
            r.session.sealer(stream).unwrap(),
            i.session.opener(stream).unwrap(),
        );
        let mut rec = Vec::new();
        s.seal(b"from the host", &mut rec).unwrap();
        assert_eq!(o.open(&mut rec).unwrap(), b"from the host");
    }
}

/// A completed full handshake for the record tests.
pub fn session() -> (InitiatorDone, ResponderDone) {
    let rcfg = responder_config(None);
    let table = Table::default();
    let dev = DeviceSigner::new();
    table.add_device(b"d", dev.public, ProofForm::Signature);
    let id = identity_of(&rcfg);
    run(
        &rcfg,
        &table,
        full(b"d", id),
        &|c| dev.raw(c),
        &mut no_tamper,
    )
    .unwrap()
}
