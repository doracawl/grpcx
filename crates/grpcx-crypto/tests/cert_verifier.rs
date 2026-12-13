//! A platform certificate verifier set on a client config: it alone
//! decides chain trust and the server name, while the handshake
//! signature is still checked against the leaf's key.

use grpcx_crypto::quic_handshake::{QuicEndpoint, QuicKeyChange, QuicSpace, QuicVersion};
use grpcx_crypto::{
    CertRejected, CertVerifier, ClientHandshake, ServerHandshake, TlsConfig, TlsError,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ED25519};
use std::sync::{Arc, Mutex};

const SERVER_NAME: &str = "loopback.example";

/// The verifier calls seen so far: (chain, server name).
type Seen = Arc<Mutex<Vec<(Vec<Vec<u8>>, String)>>>;

fn recording(seen: &Seen, verdict: Result<(), CertRejected>) -> Arc<dyn CertVerifier> {
    let seen = Arc::clone(seen);
    Arc::new(move |chain: &[&[u8]], name: &str| {
        let chain = chain.iter().map(|c| c.to_vec()).collect();
        seen.lock().unwrap().push((chain, name.to_owned()));
        verdict.clone()
    })
}

fn self_signed() -> (Vec<u8>, Vec<u8>) {
    let params = CertificateParams::new(vec![SERVER_NAME.to_owned()]).unwrap();
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.der().to_vec(), key.serialize_der())
}

/// A leaf signed by a private CA: (leaf, ca, leaf key).
fn leaf_and_ca() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec![SERVER_NAME.to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &ca, &ca_key)
        .unwrap();
    (
        leaf.der().to_vec(),
        ca.der().to_vec(),
        leaf_key.serialize_der(),
    )
}

/// Ping-pong handshake bytes; returns the client's first feed error.
fn pump(client: &mut ClientHandshake, server: &mut ServerHandshake) -> Result<(), TlsError> {
    for _ in 0..32 {
        let c2s = client.take_handshake_bytes();
        if !c2s.is_empty() {
            server.process_handshake_bytes(&c2s)?;
        }
        let s2c = server.take_handshake_bytes();
        if !s2c.is_empty() {
            client.process_handshake_bytes(&s2c)?;
        }
        if c2s.is_empty() && s2c.is_empty() {
            break;
        }
    }
    Ok(())
}

#[test]
fn an_accepting_verifier_trusts_a_cert_outside_every_root_store() {
    let (cert, key) = self_signed();
    let server_cfg = TlsConfig::server(&[&cert], &key).unwrap();
    let seen = Seen::default();
    let mut client_cfg = TlsConfig::client();
    client_cfg
        .set_cert_verifier(recording(&seen, Ok(())))
        .unwrap();

    let mut client = ClientHandshake::new(&client_cfg, SERVER_NAME).unwrap();
    let mut server = ServerHandshake::new(&server_cfg).unwrap();
    pump(&mut client, &mut server).unwrap();
    assert!(client.is_complete() && server.is_complete());
    assert_eq!(client.cert_rejection(), None);

    let mut client = client.into_connection().unwrap();
    let mut server = server.into_connection().unwrap();
    let wire = client.encrypt_app_data(b"ping").unwrap();
    assert_eq!(server.decrypt_app_data(&wire).unwrap(), b"ping");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn the_verifier_sees_the_chain_leaf_first_and_the_server_name() {
    let (leaf, ca, key) = leaf_and_ca();
    let server_cfg = TlsConfig::server(&[&leaf, &ca], &key).unwrap();
    for name in [SERVER_NAME, "127.0.0.1"] {
        let seen = Seen::default();
        let mut client_cfg = TlsConfig::client();
        client_cfg
            .set_cert_verifier(recording(&seen, Ok(())))
            .unwrap();
        let mut client = ClientHandshake::new(&client_cfg, name).unwrap();
        let mut server = ServerHandshake::new(&server_cfg).unwrap();
        pump(&mut client, &mut server).unwrap();
        assert!(client.is_complete());
        assert_eq!(
            *seen.lock().unwrap(),
            [(vec![leaf.clone(), ca.clone()], name.to_owned())]
        );
    }
}

#[test]
fn a_rejecting_verifier_fails_the_handshake_with_its_reason() {
    let (cert, key) = self_signed();
    let server_cfg = TlsConfig::server(&[&cert], &key).unwrap();
    let seen = Seen::default();
    let reason = CertRejected("not in the platform trust store".to_owned());
    let mut client_cfg = TlsConfig::client();
    // the root store is not consulted once a verifier is set
    client_cfg.add_root_cert(&cert).unwrap();
    client_cfg
        .set_cert_verifier(recording(&seen, Err(reason.clone())))
        .unwrap();

    let mut client = ClientHandshake::new(&client_cfg, SERVER_NAME).unwrap();
    let mut server = ServerHandshake::new(&server_cfg).unwrap();
    assert_eq!(pump(&mut client, &mut server), Err(TlsError::BadCert));
    assert!(!client.is_complete());
    assert_eq!(client.cert_rejection(), Some(&reason));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn a_server_config_takes_no_verifier() {
    let (cert, key) = self_signed();
    let mut server_cfg = TlsConfig::server(&[&cert], &key).unwrap();
    let seen = Seen::default();
    assert_eq!(
        server_cfg.set_cert_verifier(recording(&seen, Ok(()))),
        Err(TlsError::BadConfig)
    );
}

#[test]
fn a_forged_certificate_verify_fails_even_when_the_verifier_accepts() {
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;

    #[derive(Debug)]
    struct Forged(Arc<CertifiedKey>);
    impl ResolvesServerCert for Forged {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    // the server presents one certificate but signs with another key
    let (cert, _) = self_signed();
    let (_, other_key) = self_signed();
    let provider = rustls::crypto::ring::default_provider();
    let signing = provider
        .key_provider
        .load_private_key(rustls::pki_types::PrivatePkcs8KeyDer::from(other_key).into())
        .unwrap();
    let certified = CertifiedKey::new(vec![cert.into()], signing);
    let server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Forged(Arc::new(certified))));
    let mut server = rustls::ServerConnection::new(Arc::new(server_cfg)).unwrap();

    let seen = Seen::default();
    let mut client_cfg = TlsConfig::client();
    client_cfg
        .set_cert_verifier(recording(&seen, Ok(())))
        .unwrap();
    let mut client = ClientHandshake::new(&client_cfg, SERVER_NAME).unwrap();

    let mut result = Ok(());
    for _ in 0..32 {
        let c2s = client.take_handshake_bytes();
        server.read_tls(&mut c2s.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        let mut s2c = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut s2c).unwrap();
        }
        result = client.process_handshake_bytes(&s2c);
        if result.is_err() || (c2s.is_empty() && s2c.is_empty()) {
            break;
        }
    }
    assert_eq!(result, Err(TlsError::BadCert));
    assert!(!client.is_complete());
    assert_eq!(seen.lock().unwrap().len(), 1, "the chain was accepted");
    assert_eq!(client.cert_rejection(), None);
}

#[test]
fn a_quic_endpoint_reports_the_verifier_reason() {
    let (cert, key) = self_signed();
    let server_cfg = TlsConfig::server(&[&cert], &key).unwrap();
    let reason = CertRejected("pin mismatch".to_owned());
    for verdict in [Ok(()), Err(reason.clone())] {
        let seen = Seen::default();
        let mut client_cfg = TlsConfig::client();
        client_cfg
            .set_cert_verifier(recording(&seen, verdict.clone()))
            .unwrap();
        let mut client =
            QuicEndpoint::new_client(&client_cfg, QuicVersion::V1, SERVER_NAME, b"c".to_vec())
                .unwrap();
        let mut server =
            QuicEndpoint::new_server(&server_cfg, QuicVersion::V1, b"s".to_vec()).unwrap();
        let next = |kc: &QuicKeyChange| match kc {
            QuicKeyChange::Handshake(_) => QuicSpace::Handshake,
            QuicKeyChange::OneRtt(_) => QuicSpace::ApplicationData,
        };
        let (mut c_space, mut s_space) = (QuicSpace::Initial, QuicSpace::Initial);
        let mut result = Ok(());
        for _ in 0..16 {
            let (c2s, kc) = client.write_hs();
            if !c2s.is_empty() {
                server.read_hs_in_space(&c2s, c_space).unwrap();
            }
            if let Some(kc) = kc {
                c_space = next(&kc);
            }
            let (s2c, kc) = server.write_hs();
            if !s2c.is_empty() {
                result = client.read_hs_in_space(&s2c, s_space);
            }
            if let Some(kc) = kc {
                s_space = next(&kc);
            }
            if result.is_err() || (c2s.is_empty() && s2c.is_empty()) {
                break;
            }
        }
        match verdict {
            Ok(()) => {
                assert_eq!(result, Ok(()));
                assert!(!client.is_handshaking());
                assert_eq!(client.cert_rejection(), None);
            }
            Err(_) => {
                assert_eq!(result, Err(TlsError::BadCert));
                assert_eq!(client.cert_rejection(), Some(&reason));
            }
        }
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
}
