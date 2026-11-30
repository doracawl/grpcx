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
