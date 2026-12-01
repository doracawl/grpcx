//! Fuzz drivers for the end-to-end channel, re-exported through
//! `__fuzz_helpers`. Each must never panic on any input; the record
//! driver also checks that untampered records in order always open.

use crate::e2e::wire::Body3;
use crate::e2e::{
    AfterHello, DeviceKey, DeviceProof, Devices, Initiator, InitiatorConfig, InitiatorMode,
    LaunchRecord, PairingOffer, ProofForm, RecordOpener, RecordSealer, RelyingParty, Responder,
    ResponderConfig, VersionRange, WebAuthnAssertion, json, verify_assertion,
};
use crate::secret::Secret32;
use crate::{EcdsaP256, Ed25519KeyPair, Sig};
use alloc::vec::Vec;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

extern crate std;

struct Fixture {
    responder: ResponderConfig,
    device_pkcs8: Vec<u8>,
    device_public: [u8; 65],
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let device_pkcs8 = EcdsaP256::generate_pkcs8().expect("keygen");
        let device_public = EcdsaP256::public_key_of(&device_pkcs8).expect("public key");
        Fixture {
            responder: ResponderConfig {
                identity: Ed25519KeyPair::from_seed(&[0x42; 32]).expect("seed"),
                versions: VersionRange { min: 1, cur: 2 },
                pairing: Some(PairingOffer::new(Secret32::from_bytes([0x24; 32]))),
                relying_party: Some(RelyingParty {
                    rp_id: "rp.example".into(),
                    origins: alloc::vec!["https://rp.example".into()],
                }),
            },
            device_pkcs8,
            device_public,
        }
    })
}

impl Devices for Fixture {
    fn device(&self, id: &[u8]) -> Option<DeviceKey> {
        let form = match id.first() {
            Some(b'w') => ProofForm::WebAuthn { sign_count: 0 },
            Some(_) => ProofForm::Signature,
            None => return None,
        };
        Some(DeviceKey {
            public_key: self.device_public,
            form,
        })
    }
    fn launch(&self, resume_id: &[u8; 16]) -> Option<LaunchRecord> {
        (resume_id[0] & 1 == 0).then(|| LaunchRecord {
            device_id: alloc::vec![b'd'],
            resume_id: *resume_id,
            key: Secret32::from_bytes([resume_id[1]; 32]),
        })
    }
}

fn start(f: &Fixture) -> (Initiator, Vec<u8>) {
    Initiator::start(InitiatorConfig {
        responder_identity: f.responder.identity.public_key(),
        versions: VersionRange { min: 1, cur: 2 },
        mode: InitiatorMode::Full {
            device_id: alloc::vec![b'd'],
        },
    })
    .expect("start")
}

/// Byte 0 picks the surface: 0 responder message 1, 1 initiator
/// message 2, 2 responder message 3 after a real message 1, 3 the
/// sealed body of message 3, 4 a real handshake with one message
/// xor-ed with the input, 5 a WebAuthn assertion and its JSON.
pub fn drive_e2e_handshake(data: &[u8]) {
    let Some((&op, rest)) = data.split_first() else {
        return;
    };
    let f = fixture();
    match op % 6 {
        0 => {
            let _ = Responder::accept(&f.responder, rest);
        }
        1 => {
            let _ = start(f).0.on_hello(rest);
        }
        2 => {
            let (_, m1) = start(f);
            let (resp, _) = Responder::accept(&f.responder, &m1).expect("accept");
            let _ = resp.finish(&f.responder, f, rest);
        }
        3 => {
            let _ = Body3::parse(rest);
        }
        4 => tampered_handshake(f, rest),
        _ => webauthn(f, rest),
    }
}

fn tampered_handshake(f: &Fixture, rest: &[u8]) {
    let Some((&which, mask)) = rest.split_first() else {
        return;
    };
    let which = which % 3;
    // xor the mask into one message at an offset; true if a byte changed
    let xor = |m: &mut Vec<u8>| -> bool {
        if mask.len() < 2 || m.is_empty() {
            return false;
        }
        let at = usize::from(u16::from_be_bytes([mask[0], mask[1]])) % m.len();
        let mut changed = false;
        for (slot, b) in m.iter_mut().skip(at).zip(&mask[2..]) {
            *slot ^= b;
            changed |= *b != 0;
        }
        changed
    };
    let (init, mut m1) = start(f);
    let touched_early = which == 0 && xor(&mut m1);
    let Ok((resp, mut m2)) = Responder::accept(&f.responder, &m1) else {
        return;
    };
    let touched_early = touched_early || (which == 1 && xor(&mut m2));
    let Ok(AfterHello::NeedProof(req)) = init.on_hello(&m2) else {
        return;
    };
    assert!(
        !touched_early,
        "a changed message 1 or 2 got past the initiator"
    );
    let sig = EcdsaP256::sign(&f.device_pkcs8, req.challenge()).expect("sign");
    let Ok(raw) = sig.try_into() else { return };
    let mut done = req.finish(DeviceProof::Raw(raw)).expect("finish");
    let touched = which == 2 && xor(&mut done.msg3);
    let ok = resp.finish(&f.responder, f, &done.msg3).is_ok();
    assert_eq!(
        ok, !touched,
        "message 3 outcome does not match whether it was changed"
    );
}

fn webauthn(f: &Fixture, rest: &[u8]) {
    let _ = json::object_members(rest);
    if rest.len() < 4 {
        return;
    }
    let ad_len = usize::from(rest[0]).min(rest.len() - 1);
    let (ad, tail) = rest[1..].split_at(ad_len);
    let cd_len = usize::from(rest.get(1).copied().unwrap_or(0)).min(tail.len());
    let (cd, sig) = tail.split_at(cd_len);
    let a = WebAuthnAssertion {
        authenticator_data: ad.to_vec(),
        client_data_json: cd.to_vec(),
        signature: sig.to_vec(),
    };
    let rp = f.responder.relying_party.as_ref().expect("rp");
    let _ = verify_assertion(rp, &f.device_public, &[7; 32], &a, 0, true);
}

/// A script of records over one stream; each step is `op, len, b`
/// followed by `len` payload bytes. Ops: open an arbitrary record;
/// seal a record (the clock moves on `b` minutes first, so time-driven
/// key changes happen) and open it, optionally corrupted; seal one and
/// drop it; let the sealer or the opener retire an old key; seal the
/// end-of-stream record. Valid records in order must always open. A
/// corrupted record, or the record after a dropped one, must be
/// refused and ends the script: the sealer has used its counter, so
/// the stream cannot go on, as on a real transport.
pub fn drive_e2e_record(data: &[u8]) {
    let dir = Secret32::from_bytes([9; 32]);
    let mut sealer = RecordSealer::new(&dir, 1);
    let mut opener = RecordOpener::new(&dir, 1);
    let t0 = Instant::now();
    let mut clock = Duration::ZERO;
    let mut out = Vec::new();
    let mut dropped = false;
    let mut i = 0;
    while i + 3 <= data.len() {
        let (op, a, b) = (data[i], data[i + 1], data[i + 2]);
        i += 3;
        let n = usize::from(a).min(data.len() - i);
        let chunk = &data[i..i + n];
        i += n;
        clock += Duration::from_secs(u64::from(b) * 60);
        let now = t0 + clock;
        match op % 7 {
            0 => {
                let mut rec = chunk.to_vec();
                let _ = opener.open_at(now, &mut rec);
            }
            3 => {
                out.clear();
                if sealer.seal_at(now, chunk, &mut out).is_err() {
                    return;
                }
                dropped = true;
            }
            4 => {
                if sealer.rekey_if_due(now).is_err() {
                    return;
                }
            }
            5 => {
                opener.rekey_if_due(now);
            }
            6 => {
                out.clear();
                sealer.seal_end(&mut out).expect("first end record");
                let got = opener.open_at(now, &mut out).map(<[u8]>::is_empty);
                if dropped {
                    assert!(got.is_err(), "end record after a dropped one accepted");
                } else {
                    assert_eq!(got, Ok(true), "valid end record refused");
                    assert!(opener.is_ended());
                }
                return;
            }
            _ => {
                out.clear();
                if sealer.seal_at(now, chunk, &mut out).is_err() {
                    return;
                }
                let corrupt = op % 7 == 2 && n > 0;
                if corrupt {
                    let at = usize::from(b) % out.len();
                    out[at] ^= 0x5a;
                }
                let got = opener.open_at(now, &mut out).map(|p| p == chunk);
                if corrupt || dropped {
                    assert!(got.is_err(), "corrupted or out-of-sequence record accepted");
                    return;
                }
                assert_eq!(got, Ok(true), "valid record refused");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drivers_run_over_a_spread() {
        let spread: Vec<u8> = (0u16..600).map(|i| (i * 7) as u8).collect();
        for op in 0u8..6 {
            let mut d = alloc::vec![op];
            d.extend_from_slice(&spread);
            drive_e2e_handshake(&d);
            drive_e2e_handshake(&d[..d.len().min(5)]);
        }
        drive_e2e_handshake(&[4, 2, 0, 3]);
        drive_e2e_handshake(&[4, 2, 0, 3, 1]);
        drive_e2e_record(&spread);
        drive_e2e_record(&[1, 4, 200, 1, 2, 3, 4, 2, 4, 9, 1, 2, 3, 4]);
        // a corrupted record after a time-driven key change, then another
        drive_e2e_record(&[10, 0, 0, 47, 2, 62, 8, 0, 10, 4, 207, 0]);
        // a dropped record, then one that must be refused
        drive_e2e_record(&[3, 0, 0, 1, 0, 0]);
        drive_e2e_record(&[1, 1, 0, 9, 3, 0, 0, 6, 0, 0]);
        // records then the end record
        drive_e2e_record(&[1, 1, 0, 9, 6, 0, 0]);
        // the opener retires its key while the sender is idle
        drive_e2e_record(&[1, 0, 0, 5, 0, 70, 1, 0, 0, 6, 0, 0]);
        // the sealer retires its key while idle, then the opener
        drive_e2e_record(&[1, 0, 0, 4, 0, 60, 5, 0, 10, 1, 0, 0, 1, 0, 90, 6, 0, 0]);
    }
}
