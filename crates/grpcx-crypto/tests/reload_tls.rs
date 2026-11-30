//! Certificate reload as a rotation does it: each pair lands in
//! its own `certs.<n>/` directory and a relative `current` link is
//! swapped atomically; the server opens `current/fullchain.pem` and
//! `current/privkey.pem`. New handshakes get the new certificate,
//! a session established before the swap keeps working, and a bad
//! pair is refused while the old one keeps serving.

#![cfg(unix)]

use grpcx_crypto::{
    CertLoadError, ClientHandshake, ReloadableTls, ServerHandshake, TlsConfig, TlsConnection,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, date_time_ymd};
use std::path::{Path, PathBuf};

const SERVER_NAME: &str = "relay.example";

struct Pair {
    cert_pem: String,
    key_pem: String,
    cert_der: Vec<u8>,
}

fn mint(years: Option<(i32, i32)>) -> Pair {
    let mut params = CertificateParams::new(vec![SERVER_NAME.to_string()]).expect("params");
    if let Some((from, to)) = years {
        params.not_before = date_time_ymd(from, 1, 1);
        params.not_after = date_time_ymd(to, 1, 1);
    }
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("kp");
    let cert = params.self_signed(&kp).expect("cert");
    Pair {
        cert_pem: cert.pem(),
        key_pem: kp.serialize_pem(),
        cert_der: cert.der().to_vec(),
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("grpcx-reload-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        Dir(p)
    }

    /// Write `certs.<n>/` and point `current` at it the way a
    /// rotation does: a new relative link renamed over the old.
    fn rotate(&self, n: u32, cert_pem: &str, key_pem: &str) {
        let name = format!("certs.{n}");
        let d = self.0.join(&name);
        std::fs::create_dir_all(&d).expect("mkdir certs");
        std::fs::write(d.join("fullchain.pem"), cert_pem).expect("cert");
        std::fs::write(d.join("privkey.pem"), key_pem).expect("key");
        let tmp = self.0.join("current.tmp");
        let _ = std::fs::remove_file(&tmp);
        std::os::unix::fs::symlink(&name, &tmp).expect("symlink");
        std::fs::rename(&tmp, self.0.join("current")).expect("swap");
    }

    fn cert(&self) -> PathBuf {
        self.0.join("current/fullchain.pem")
    }

    fn key(&self) -> PathBuf {
        self.0.join("current/privkey.pem")
    }

    fn drop_certs(&self, n: u32) {
        std::fs::remove_dir_all(self.0.join(format!("certs.{n}"))).expect("rm certs");
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Handshake against `server` with a client that trusts only
/// `trusted`; `None` when the handshake fails.
fn connect(server: &TlsConfig, trusted: &[u8]) -> Option<(TlsConnection, TlsConnection)> {
    let mut client_cfg = TlsConfig::client();
    client_cfg.add_root_cert(trusted).expect("root");
    let mut c = ClientHandshake::new(&client_cfg, SERVER_NAME).expect("client");
    let mut s = ServerHandshake::new(server).expect("server");
    for _ in 0..32 {
        let c2s = c.take_handshake_bytes();
        if !c2s.is_empty() {
            s.process_handshake_bytes(&c2s).ok()?;
        }
        let s2c = s.take_handshake_bytes();
        if !s2c.is_empty() {
            c.process_handshake_bytes(&s2c).ok()?;
        }
        if c2s.is_empty() && s2c.is_empty() {
            break;
        }
    }
    Some((c.into_connection().ok()?, s.into_connection().ok()?))
}

fn round_trip(pair: &mut (TlsConnection, TlsConnection)) {
    let wire = pair.0.encrypt_app_data(b"ping").expect("encrypt");
    assert_eq!(pair.1.decrypt_app_data(&wire).expect("decrypt"), b"ping");
}

fn load(dir: &Dir) -> ReloadableTls {
    ReloadableTls::from_files(dir.cert(), dir.key()).expect("first load")
}

#[test]
fn a_swapped_link_serves_the_new_pair_and_old_sessions_survive() {
    let dir = Dir::new("swap");
    let (a, b) = (mint(None), mint(None));
    dir.rotate(1, &a.cert_pem, &a.key_pem);
    let mut tls = load(&dir);
    assert_eq!(tls.check_changed(), Ok(false));
    let mut old = connect(&tls.current(), &a.cert_der).expect("pair a serves");

    dir.rotate(2, &b.cert_pem, &b.key_pem);
    assert_eq!(tls.check_changed(), Ok(true));
    assert_eq!(tls.check_changed(), Ok(false));
    assert!(connect(&tls.current(), &a.cert_der).is_none());
    let mut new = connect(&tls.current(), &b.cert_der).expect("pair b serves");
    round_trip(&mut old);
    round_trip(&mut new);

    // the rotation prunes the old directory; nothing loaded depends on it
    dir.drop_certs(1);
    round_trip(&mut old);
    assert!(connect(&tls.current(), &b.cert_der).is_some());
}

#[test]
fn reload_is_explicit_and_keeps_the_old_pair_on_failure() {
    let dir = Dir::new("bad");
    let (a, b, c) = (mint(None), mint(None), mint(None));
    dir.rotate(1, &a.cert_pem, &a.key_pem);
    let mut tls = load(&dir);

    // certificate c with key b
    dir.rotate(2, &c.cert_pem, &b.key_pem);
    assert_eq!(tls.reload(), Err(CertLoadError::KeyMismatch));
    assert!(connect(&tls.current(), &a.cert_der).is_some());
    // a failed pair is not retried until the files change again
    assert_eq!(tls.check_changed(), Ok(false));

    let expired = mint(Some((2000, 2001)));
    dir.rotate(3, &expired.cert_pem, &expired.key_pem);
    assert!(matches!(
        tls.check_changed(),
        Err(CertLoadError::Expired(_))
    ));

    let early = mint(Some((2090, 2091)));
    dir.rotate(4, &early.cert_pem, &early.key_pem);
    assert!(matches!(tls.reload(), Err(CertLoadError::NotYetValid(_))));
    // retried by check_changed only once its notBefore has passed
    assert_eq!(tls.check_changed(), Ok(false));

    dir.rotate(5, "not pem", &b.key_pem);
    assert!(matches!(tls.reload(), Err(CertLoadError::Pem(_))));

    std::fs::remove_file(dir.0.join("current")).expect("unlink");
    assert!(matches!(tls.reload(), Err(CertLoadError::Read { .. })));
    assert!(connect(&tls.current(), &a.cert_der).is_some());

    dir.rotate(6, &b.cert_pem, &b.key_pem);
    assert_eq!(tls.reload(), Ok(()));
    assert!(connect(&tls.current(), &b.cert_der).is_some());
}

#[test]
fn alpn_survives_a_reload() {
    let dir = Dir::new("alpn");
    let (a, b) = (mint(None), mint(None));
    dir.rotate(1, &a.cert_pem, &a.key_pem);
    let mut tls = load(&dir);
    tls.set_alpn(&[b"h3"]);
    dir.rotate(2, &b.cert_pem, &b.key_pem);
    assert_eq!(tls.check_changed(), Ok(true));
    let mut client_cfg = TlsConfig::client();
    client_cfg.add_root_cert(&b.cert_der).expect("root");
    client_cfg.set_alpn(&[b"h3"]);
    let mut c = ClientHandshake::new(&client_cfg, SERVER_NAME).expect("client");
    let mut s = ServerHandshake::new(&tls.current()).expect("server");
    for _ in 0..32 {
        let c2s = c.take_handshake_bytes();
        if !c2s.is_empty() {
            s.process_handshake_bytes(&c2s).expect("s");
        }
        let s2c = s.take_handshake_bytes();
        if !s2c.is_empty() {
            c.process_handshake_bytes(&s2c).expect("c");
        }
        if c2s.is_empty() && s2c.is_empty() {
            break;
        }
    }
    let conn = c.into_connection().expect("client conn");
    assert_eq!(conn.alpn_protocol().as_deref(), Some(b"h3".as_ref()));
}

#[test]
fn a_plain_file_replaced_in_place_is_noticed() {
    let dir = Dir::new("plain");
    let (a, b) = (mint(None), mint(None));
    let (cert, key): (&Path, &Path) = (&dir.0.join("c.pem"), &dir.0.join("k.pem"));
    std::fs::write(cert, &a.cert_pem).expect("cert");
    std::fs::write(key, &a.key_pem).expect("key");
    let mut tls = ReloadableTls::from_files(cert, key).expect("load");
    // write-then-rename, as editors and deploy tools do
    std::fs::write(dir.0.join("c.new"), &b.cert_pem).expect("cert");
    std::fs::write(dir.0.join("k.new"), &b.key_pem).expect("key");
    std::fs::rename(dir.0.join("c.new"), cert).expect("mv");
    std::fs::rename(dir.0.join("k.new"), key).expect("mv");
    assert_eq!(tls.check_changed(), Ok(true));
    assert!(connect(&tls.current(), &b.cert_der).is_some());
}

#[test]
fn server_from_pem_checks_the_key() {
    let (a, b) = (mint(None), mint(None));
    assert!(TlsConfig::server_from_pem(a.cert_pem.as_bytes(), a.key_pem.as_bytes()).is_ok());
    assert_eq!(
        TlsConfig::server_from_pem(a.cert_pem.as_bytes(), b.key_pem.as_bytes()).err(),
        Some(CertLoadError::KeyMismatch)
    );
}
