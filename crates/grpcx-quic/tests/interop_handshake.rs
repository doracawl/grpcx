//! Handshakes with RFC 9000 transport parameters on both sides:
//! random connection ids, the id parameters checked, and a
//! coalesced server flight.

use grpcx_crypto::TlsConfig;
use grpcx_quic::{QuicConnection, TransportParams};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

fn configs() -> (TlsConfig, TlsConfig) {
    let params = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("kp");
    let cert = params.self_signed(&kp).expect("cert");
    let mut s = TlsConfig::server(&[cert.der()], &kp.serialize_der()).expect("server");
    s.set_alpn(&[b"h3"]);
    let mut c = TlsConfig::client();
    c.add_root_cert(cert.der()).expect("root");
    c.set_alpn(&[b"h3"]);
    (c, s)
}

fn pair() -> (QuicConnection, QuicConnection) {
    let (c, s) = configs();
    let tp = TransportParams::default().encode();
    (
        QuicConnection::new_client(&c, "localhost", tp.clone()).expect("client"),
        QuicConnection::new_server(&s, tp).expect("server"),
    )
}

/// Drive both ends; `merge` coalesces each pump's leading
/// datagrams into one, as a peer may.
fn drive(c: &mut QuicConnection, s: &mut QuicConnection, merge: bool) {
    let mut to_s: Vec<Vec<u8>> = Vec::new();
    for _ in 0..12 {
        let mut to_c = Vec::new();
        for d in to_s.drain(..) {
            to_c.extend(s.pump(Some(&d)).expect("server pump"));
        }
        to_c.extend(s.pump(None).expect("server idle"));
        if merge && to_c.len() > 1 {
            // long-header packets carry their length and may lead;
            // a short-header packet runs to the datagram's end
            let longs = to_c.iter().take_while(|d| d[0] & 0x80 != 0).count();
            let take = (longs + 1).min(to_c.len());
            let merged: Vec<u8> = to_c.drain(..take).collect::<Vec<_>>().concat();
            to_c.insert(0, merged);
        }
        for d in to_c {
            to_s.extend(c.pump(Some(&d)).expect("client pump"));
        }
        to_s.extend(c.pump(None).expect("client idle"));
    }
}

#[test]
fn random_ids_and_checked_parameters_reach_one_rtt() {
    let (mut c, mut s) = pair();
    drive(&mut c, &mut s, false);
    assert!(c.is_established() && s.is_established());
    assert_ne!(c.local_cid(), s.local_cid());
    let (c2, _) = pair();
    assert_ne!(
        c.local_cid(),
        c2.local_cid(),
        "ids are not derived from the server name"
    );
}

#[test]
fn a_coalesced_server_flight_is_read_packet_by_packet() {
    let (mut c, mut s) = pair();
    drive(&mut c, &mut s, true);
    assert!(c.is_established() && s.is_established());
}

#[test]
fn junk_after_a_coalesced_packet_is_ignored() {
    let (mut c, mut s) = pair();
    let mut first = c.pump(None).expect("client hello");
    first[0].extend_from_slice(&[0xc0, 0, 0, 0, 1, 99]);
    let out = s.pump(Some(&first[0])).expect("server");
    assert!(!out.is_empty(), "the Initial before the junk is answered");
}

/// Drive to 1-RTT on a timed clock; returns the clock.
fn establish_timed(c: &mut QuicConnection, s: &mut QuicConnection) -> u64 {
    let mut now = 1_000u64;
    let mut to_s: Vec<Vec<u8>> = Vec::new();
    for _ in 0..40 {
        let mut to_c = Vec::new();
        for d in to_s.drain(..) {
            to_c.extend(s.pump_at(Some(&d), false, now).expect("server"));
        }
        to_c.extend(s.pump_at(None, true, now).expect("server idle"));
        for d in to_c {
            to_s.extend(c.pump_at(Some(&d), false, now).expect("client"));
        }
        to_s.extend(c.pump_at(None, true, now).expect("client idle"));
        now += 1_000;
    }
    assert!(c.is_established() && s.is_established());
    now
}

#[test]
fn a_vanished_peer_costs_a_bounded_number_of_wakeups() {
    let (mut c, mut s) = pair();
    s.set_keepalive_us(10_000_000);
    s.set_idle_timeout_us(30_000_000);
    let mut now = establish_timed(&mut c, &mut s);
    // the client is gone: the server pumps only when its next
    // deadline comes, at least 1 ms apart, like a parking driver
    let mut wakes = 0;
    let end = loop {
        let next = s.next_deadline_us().expect("an armed deadline");
        now = next.max(now + 1_000);
        wakes += 1;
        match s.pump_at(None, true, now) {
            Ok(_) => {}
            Err(e) => break e,
        }
        assert!(wakes < 10_000, "woke {wakes} times by {now} us");
    };
    assert_eq!(end, grpcx_quic::Error::Timeout);
    // keepalive PINGs and their probe retries (backoff capped at
    // 64 PTOs, a few ms each on this clock) over 30 s: a few a
    // second, where a 1 ms spin would be ~20 000
    assert!(wakes < 500, "{wakes} wakeups before the idle timeout");
}

#[test]
fn a_flight_held_by_the_amplification_limit_goes_out_after_validation() {
    // a certificate of several KiB: the server's first flight is
    // more than three times the client's 1200-byte Initial
    let names: Vec<String> = (0..300).map(|i| format!("host-{i:03}.example")).collect();
    let mut names_with_localhost = vec!["localhost".to_string()];
    names_with_localhost.extend(names);
    let params = CertificateParams::new(names_with_localhost).expect("params");
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("kp");
    let cert = params.self_signed(&kp).expect("cert");
    assert!(
        cert.der().len() > 4000,
        "cert of {} bytes",
        cert.der().len()
    );
    let mut stls = TlsConfig::server(&[cert.der()], &kp.serialize_der()).expect("server");
    stls.set_alpn(&[b"h3"]);
    let mut ctls = TlsConfig::client();
    ctls.add_root_cert(cert.der()).expect("root");
    ctls.set_alpn(&[b"h3"]);
    let tp = TransportParams::default().encode();
    let mut c = QuicConnection::new_client(&ctls, "localhost", tp.clone()).expect("client");
    let mut s = QuicConnection::new_server(&stls, tp).expect("server");

    let hello = c.pump(None).expect("hello");
    let received: usize = hello.iter().map(Vec::len).sum();
    let mut first = Vec::new();
    for d in &hello {
        first.extend(s.pump(Some(d)).expect("server"));
    }
    let sent: usize = first.iter().map(Vec::len).sum();
    assert!(
        sent <= 3 * received,
        "sent {sent} for {received} before validation"
    );
    // untimed pumps never resend: the client can only finish with
    // the held datagrams, released by its first Handshake packet
    let mut to_c = first;
    for _ in 0..12 {
        let mut to_s = Vec::new();
        for d in to_c.drain(..) {
            to_s.extend(c.pump(Some(&d)).expect("client"));
        }
        to_s.extend(c.pump(None).expect("client idle"));
        for d in to_s {
            to_c.extend(s.pump(Some(&d)).expect("server"));
        }
        to_c.extend(s.pump(None).expect("server idle"));
    }
    assert!(c.is_established() && s.is_established());
}
