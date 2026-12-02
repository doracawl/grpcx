//! Server configs from PEM text, with the key checked against
//! the leaf certificate and the leaf's validity window checked
//! against the clock.

use crate::pem::{self, KeyEncoding, PemError};
use crate::tls_impl::ConfigInner;
use crate::{TlsConfig, x509};
use alloc::sync::Arc;
use alloc::vec::Vec;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use std::path::PathBuf;

/// Why a certificate/key pair was not loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertLoadError {
    /// A file could not be read.
    Read {
        /// The path as given.
        path: PathBuf,
        /// The I/O error kind.
        kind: std::io::ErrorKind,
    },
    /// A PEM file is malformed or lacks the expected block.
    Pem(PemError),
    /// The leaf certificate does not parse, or rustls rejected the
    /// chain or key.
    BadCertificate,
    /// The private key does not belong to the leaf certificate.
    KeyMismatch,
    /// The leaf certificate's `notBefore` (Unix seconds) is in the
    /// future.
    NotYetValid(i64),
    /// The leaf certificate's `notAfter` (Unix seconds) has passed.
    Expired(i64),
}

impl core::fmt::Display for CertLoadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CertLoadError::Read { path, kind } => write!(f, "read {}: {kind}", path.display()),
            CertLoadError::Pem(e) => write!(f, "pem: {e:?}"),
            CertLoadError::BadCertificate => f.write_str("certificate or key rejected"),
            CertLoadError::KeyMismatch => f.write_str("private key does not match certificate"),
            CertLoadError::NotYetValid(t) => write!(f, "certificate not valid before {t}"),
            CertLoadError::Expired(t) => write!(f, "certificate expired at {t}"),
        }
    }
}

impl From<PemError> for CertLoadError {
    fn from(e: PemError) -> Self {
        CertLoadError::Pem(e)
    }
}

pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl TlsConfig {
    /// Server config from a PEM certificate chain (leaf first) and
    /// a PEM private key (PKCS#8, SEC1 or PKCS#1). Unlike
    /// [`TlsConfig::server`], the key must provably belong to the
    /// leaf certificate and the leaf must be inside its validity
    /// window now.
    ///
    /// # Errors
    /// See [`CertLoadError`].
    pub fn server_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, CertLoadError> {
        server_from_pem_at(cert_pem, key_pem, now_unix()).map(|(c, _)| c)
    }

    /// Client config trusting exactly the certificates in `pem`:
    /// one pinned certificate (a test relay's self-signed one), or
    /// a private CA.
    ///
    /// # Errors
    /// [`CertLoadError::Pem`] when `pem` holds no certificate,
    /// [`CertLoadError::BadCertificate`] when one is rejected.
    pub fn client_from_pem_roots(pem: &[u8]) -> Result<Self, CertLoadError> {
        let mut config = TlsConfig::client();
        for der in pem::certificates(pem)? {
            config
                .add_root_cert(&der)
                .map_err(|_| CertLoadError::BadCertificate)?;
        }
        Ok(config)
    }

    /// Client config trusting the system's root certificates: the
    /// PEM bundle named by `SSL_CERT_FILE`, else the first of
    /// [`SYSTEM_ROOT_BUNDLES`] that exists. A root in the bundle
    /// that does not parse is skipped, as other TLS stacks do.
    ///
    /// # Errors
    /// [`CertLoadError::Read`] when no bundle can be read;
    /// [`CertLoadError::BadCertificate`] when none of its roots
    /// is usable.
    pub fn client_with_system_roots() -> Result<Self, CertLoadError> {
        let env = std::env::var_os("SSL_CERT_FILE").map(PathBuf::from);
        let path = env.unwrap_or_else(|| {
            SYSTEM_ROOT_BUNDLES
                .iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
                .unwrap_or_else(|| PathBuf::from(SYSTEM_ROOT_BUNDLES[0]))
        });
        let bytes = std::fs::read(&path).map_err(|e| CertLoadError::Read {
            path: path.clone(),
            kind: e.kind(),
        })?;
        let mut config = TlsConfig::client();
        let mut added = 0;
        for der in pem::certificates(&bytes)? {
            added += usize::from(config.add_root_cert(&der).is_ok());
        }
        if added == 0 {
            return Err(CertLoadError::BadCertificate);
        }
        Ok(config)
    }
}

/// Where systems keep their trusted roots as one PEM file: macOS,
/// Alpine and the BSDs; Debian and Ubuntu; Fedora and RHEL.
pub const SYSTEM_ROOT_BUNDLES: &[&str] = &[
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
];

/// [`TlsConfig::server_from_pem`] at a given clock; also returns
/// the leaf's validity window.
pub(crate) fn server_from_pem_at(
    cert_pem: &[u8],
    key_pem: &[u8],
    now: i64,
) -> Result<(TlsConfig, (i64, i64)), CertLoadError> {
    let chain = pem::certificates(cert_pem)?;
    let (enc, key) = pem::private_key(key_pem)?;
    let window = x509::validity(&chain[0]).map_err(|_| CertLoadError::BadCertificate)?;
    if now < window.0 {
        return Err(CertLoadError::NotYetValid(window.0));
    }
    if now > window.1 {
        return Err(CertLoadError::Expired(window.1));
    }
    let key: PrivateKeyDer<'static> = match enc {
        KeyEncoding::Pkcs8 => PrivatePkcs8KeyDer::from(key).into(),
        KeyEncoding::Sec1 => PrivateSec1KeyDer::from(key).into(),
        KeyEncoding::Pkcs1 => PrivatePkcs1KeyDer::from(key).into(),
    };
    let chain: Vec<CertificateDer<'static>> = chain.into_iter().map(CertificateDer::from).collect();
    let provider = rustls::crypto::ring::default_provider();
    let signing = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|_| CertLoadError::BadCertificate)?;
    // rustls itself lets an undeterminable match through; here an
    // unprovable match is a mismatch
    rustls::sign::CertifiedKey::new(chain.clone(), signing)
        .keys_match()
        .map_err(|_| CertLoadError::KeyMismatch)?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|_| CertLoadError::BadCertificate)?;
    Ok((
        TlsConfig {
            inner: ConfigInner::Server(Arc::new(config)),
        },
        window,
    ))
}
