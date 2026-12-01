//! A real Chrome first flight (two Initial datagrams whose
//! CRYPTO frames arrive out of order, zero-length source id,
//! one-byte packet numbers) drives a server to its reply.

use grpcx_crypto::TlsConfig;
use grpcx_quic::{QuicConnection, TransportParams};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

const DG0: &[u8] = include_bytes!("fixtures/chrome-initial-0.bin");
const DG1: &[u8] = include_bytes!("fixtures/chrome-initial-1.bin");

fn server() -> QuicConnection {
    let params = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("kp");
    let cert = params.self_signed(&kp).expect("cert");
    let mut cfg = TlsConfig::server(&[cert.der()], &kp.serialize_der()).expect("cfg");
    cfg.set_alpn(&[b"h3"]);
    QuicConnection::new_server(&cfg, TransportParams::default().encode()).expect("server")
}

/// Long-header type of each datagram's first packet.
fn kinds(out: &[Vec<u8>]) -> Vec<u8> {
    out.iter().map(|d| (d[0] >> 4) & 0x03).collect()
}

fn answers_the_flight(first: &[u8], second: &[u8]) {
    let mut s = server();
    let out = s.pump(Some(first)).expect("first datagram");
    // half a ClientHello: at most an ACK, no server flight yet
    assert!(kinds(&out).iter().all(|&k| k == 0), "{:?}", kinds(&out));
    let out = s.pump(Some(second)).expect("second datagram");
    let k = kinds(&out);
    assert!(k.contains(&0), "an Initial carries the ServerHello: {k:?}");
    assert!(k.contains(&2), "Handshake packets carry the rest: {k:?}");
    for d in &out {
        assert!(d.len() <= 1252, "datagram of {} bytes", d.len());
        // the client sent a zero-length source id, so we address it with none
        assert_eq!(d[5], 0, "dcid length");
    }
    assert!(!s.is_established());
}

#[test]
fn chrome_initial_flight_in_order() {
    answers_the_flight(DG0, DG1);
}

#[test]
fn chrome_initial_flight_reordered() {
    answers_the_flight(DG1, DG0);
}

#[test]
fn a_truncated_or_corrupted_initial_is_dropped_not_fatal() {
    let mut s = server();
    assert!(s.pump(Some(&DG0[..600])).is_ok());
    let mut bad = DG0.to_vec();
    bad[700] ^= 0x40;
    assert!(s.pump(Some(&bad)).is_ok());
    // the genuine flight still works afterwards
    s.pump(Some(DG0)).expect("dg0");
    let out = s.pump(Some(DG1)).expect("dg1");
    assert!(kinds(&out).contains(&2));
}

#[test]
fn a_spoofed_initial_gets_at_most_three_times_its_bytes_and_then_times_out() {
    let mut s = server();
    let mut sent = 0usize;
    let mut now = 1_000u64;
    for d in [DG0, DG1] {
        sent += s
            .pump_at(Some(d), true, now)
            .expect("flight")
            .iter()
            .map(Vec::len)
            .sum::<usize>();
    }
    // nobody answers: handshake resends stay under the limit until
    // the handshake deadline ends the connection
    let end = loop {
        now += 50_000;
        match s.pump_at(None, true, now) {
            Ok(out) => sent += out.iter().map(Vec::len).sum::<usize>(),
            Err(e) => break e,
        }
        assert!(now < 60_000_000, "no handshake deadline");
    };
    assert_eq!(end, grpcx_quic::Error::Timeout);
    assert!(now <= 11_000_000, "deadline at {now} us");
    let received = DG0.len() + DG1.len();
    assert!(
        sent > 0 && sent <= 3 * received,
        "sent {sent} for {received}"
    );
}

#[test]
fn the_handshake_deadline_ignores_disabled_liveness() {
    let mut s = server();
    s.set_keepalive_us(u64::MAX);
    s.set_idle_timeout_us(u64::MAX);
    s.set_handshake_timeout_us(200_000);
    s.pump_at(Some(DG0), true, 1).expect("first");
    assert!(s.next_deadline_us().is_some_and(|t| t <= 200_001));
    assert_eq!(
        s.pump_at(None, true, 200_001),
        Err(grpcx_quic::Error::Timeout)
    );
}
