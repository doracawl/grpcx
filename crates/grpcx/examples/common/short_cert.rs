//! A short-lived self-signed certificate for browser tests.
//!
//! Browsers accept a self-signed certificate through
//! WebTransport's `serverCertificateHashes` when it is ECDSA
//! P-256 and valid for at most 14 days; this one is valid from
//! yesterday to ten days ahead.

use grpcx_crypto::{Hash, Sha256, TlsConfig};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, date_time_ymd};

/// Proleptic Gregorian date of a day count since 1970-01-01.
fn civil(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let y = (yoe + era * 400 + i64::from(m <= 2)) as i32;
    (y, m, d)
}

/// An `h3` server config with a fresh certificate, and the
/// certificate's SHA-256 in lowercase hex.
pub fn h3_server_config() -> (TlsConfig, String) {
    let today = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
        / 86_400) as i64;
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    let (y, m, d) = civil(today - 1);
    params.not_before = date_time_ymd(y, m, d);
    let (y, m, d) = civil(today + 10);
    params.not_after = date_time_ymd(y, m, d);
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
    let cert = params.self_signed(&kp).expect("cert");
    let mut digest = [0u8; 32];
    let mut h = Sha256::new();
    h.update(cert.der());
    h.finalize(&mut digest);
    let mut tls = TlsConfig::server(&[cert.der()], &kp.serialize_der()).expect("tls");
    tls.set_alpn(&[b"h3"]);
    (tls, digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Write `hex` to `path` whole: a temporary file renamed into
/// place, so a reader never sees a stale or partial hash.
pub fn publish_hash(path: &str, hex: &str) {
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, hex).expect("write hash");
    std::fs::rename(&tmp, path).expect("publish hash");
}
