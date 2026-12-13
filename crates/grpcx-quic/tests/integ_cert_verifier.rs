//! A platform certificate verifier on the client TLS config decides
//! whether a QUIC handshake reaches 1-RTT, and its refusal reason is
//! readable from the connection.

use grpcx_crypto::{CertRejected, TlsConfig};
use grpcx_quic::{Error, QuicConnection};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const SERVER_NAME: &str = "loopback.example";

/// Run both sides until they go quiet or the client fails.
fn drive(client: &mut QuicConnection, server: &mut QuicConnection) -> Result<(), Error> {
    let mut to_client: Vec<Vec<u8>> = Vec::new();
    for _ in 0..16 {
        let mut c_out = Vec::new();
        for dg in &to_client {
            c_out.extend(client.pump(Some(dg))?);
        }
        c_out.extend(client.pump(None)?);
        let mut s_out = Vec::new();
        for dg in &c_out {
            s_out.extend(server.pump(Some(dg)).expect("server pump"));
        }
        s_out.extend(server.pump(None).expect("server pump"));
        let quiet = c_out.is_empty() && s_out.is_empty();
        to_client = s_out;
        if quiet {
            break;
        }
    }
    Ok(())
}

fn connect(verdict: Result<(), CertRejected>) -> (QuicConnection, Result<(), Error>, usize) {
    let params = CertificateParams::new(vec![SERVER_NAME.to_owned()]).unwrap();
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let mut server_cfg = TlsConfig::server(&[cert.der()], &key.serialize_der()).unwrap();
    server_cfg.set_alpn(&[b"h3"]);

    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let leaf = cert.der().to_vec();
    let mut client_cfg = TlsConfig::client();
    client_cfg.set_alpn(&[b"h3"]);
    client_cfg
        .set_cert_verifier(Arc::new(move |chain: &[&[u8]], name: &str| {
            counted.fetch_add(1, Ordering::Relaxed);
            assert_eq!((chain, name), (&[leaf.as_slice()][..], SERVER_NAME));
            verdict.clone()
        }))
        .unwrap();

    let mut client = QuicConnection::new_client(&client_cfg, SERVER_NAME, b"c".to_vec()).unwrap();
    let mut server = QuicConnection::new_server(&server_cfg, b"s".to_vec()).unwrap();
    let result = drive(&mut client, &mut server);
    (client, result, calls.load(Ordering::Relaxed))
}

#[test]
fn an_accepting_verifier_reaches_one_rtt_without_roots() {
    let (client, result, calls) = connect(Ok(()));
    assert_eq!(result, Ok(()));
    assert!(client.is_established());
    assert_eq!(client.cert_rejection(), None);
    assert_eq!(calls, 1);
}

#[test]
fn a_rejecting_verifier_fails_the_handshake_and_keeps_its_reason() {
    let reason = CertRejected("revoked by the platform".to_owned());
    let (client, result, calls) = connect(Err(reason.clone()));
    assert_eq!(result, Err(Error::BadCrypto));
    assert!(!client.is_established());
    assert_eq!(client.cert_rejection(), Some(&reason));
    assert_eq!(calls, 1);
}
