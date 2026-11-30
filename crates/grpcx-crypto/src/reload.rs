//! Server certificates loaded from PEM files, and reloaded when the
//! files are replaced.
//!
//! The library installs no signal handler and runs no watcher: the
//! server calls [`ReloadableTls::reload`] on its own trigger (for
//! example SIGHUP after a certificate rotation) and may call
//! [`ReloadableTls::check_changed`] on a timer as a backstop.
//! Connections hold the configuration they were created with, so
//! a reload affects only connections accepted afterwards.

use crate::pem::{self, KeyEncoding, PemError};
use crate::tls_impl::ConfigInner;
use crate::{TlsConfig, x509};
use alloc::sync::Arc;
use alloc::vec::Vec;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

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

fn now_unix() -> i64 {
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
}

/// [`TlsConfig::server_from_pem`] at a given clock; also returns
/// the leaf's validity window.
fn server_from_pem_at(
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

/// What the two paths currently resolve through: the text of every
/// symbolic link on the way (as `readlink` returns it, never a
/// canonical path) and the identity of each file reached.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Origin {
    links: Vec<(PathBuf, OsString)>,
    files: Vec<(u64, u64, u64, i64, i64)>,
}

fn origin(paths: [&Path; 2]) -> Origin {
    use std::os::unix::fs::MetadataExt;
    let mut o = Origin::default();
    for path in paths {
        let mut prefix = PathBuf::new();
        for comp in path.components() {
            prefix.push(comp);
            if let Ok(target) = std::fs::read_link(&prefix)
                && !o.links.iter().any(|(p, _)| *p == prefix)
            {
                o.links.push((prefix.clone(), target.into_os_string()));
            }
        }
        // a missing file still yields a distinct origin
        let id = std::fs::metadata(path).map_or((0, 0, 0, 0, 0), |m| {
            (m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec())
        });
        o.files.push(id);
    }
    o
}

fn read(path: &Path) -> Result<Vec<u8>, CertLoadError> {
    std::fs::read(path).map_err(|e| CertLoadError::Read {
        path: path.to_path_buf(),
        kind: e.kind(),
    })
}

/// A server [`TlsConfig`] backed by a certificate file and a key
/// file, replaced in place by [`reload`](Self::reload).
///
/// The paths are opened exactly as given on every load, so a
/// directory link such as `certs/current -> certs.<ts>` that is
/// swapped atomically is followed to its new target. A failed
/// load keeps serving the previous pair, which lives in memory
/// and does not depend on its files still existing.
pub struct ReloadableTls {
    cert_path: PathBuf,
    key_path: PathBuf,
    alpn: Vec<Vec<u8>>,
    current: Arc<TlsConfig>,
    validity: (i64, i64),
    seen: Origin,
}

impl ReloadableTls {
    /// Load the pair once.
    ///
    /// # Errors
    /// See [`CertLoadError`]; nothing is served without a valid
    /// first pair.
    pub fn from_files(
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
    ) -> Result<Self, CertLoadError> {
        let mut r = ReloadableTls {
            cert_path: cert_path.into(),
            key_path: key_path.into(),
            alpn: Vec::new(),
            current: Arc::new(TlsConfig::client()),
            validity: (0, 0),
            seen: Origin::default(),
        };
        r.reload()?;
        Ok(r)
    }

    /// Set the ALPN list on the current config and every later one.
    pub fn set_alpn(&mut self, protocols: &[&[u8]]) {
        self.alpn = protocols.iter().map(|p| p.to_vec()).collect();
        let mut config = TlsConfig {
            inner: match &self.current.inner {
                ConfigInner::Server(s) => ConfigInner::Server(s.clone()),
                ConfigInner::Client { .. } => unreachable!("always a server config"),
            },
        };
        config.set_alpn(protocols);
        self.current = Arc::new(config);
    }

    /// The config new connections should use. Connections keep the
    /// `Arc` they were created from.
    pub fn current(&self) -> Arc<TlsConfig> {
        self.current.clone()
    }

    /// The current leaf certificate's `(notBefore, notAfter)` in
    /// Unix seconds.
    pub fn validity(&self) -> (i64, i64) {
        self.validity
    }

    /// Read both files again and switch to them. On error the
    /// previous pair stays current.
    ///
    /// # Errors
    /// See [`CertLoadError`].
    pub fn reload(&mut self) -> Result<(), CertLoadError> {
        let paths = [self.cert_path.as_path(), self.key_path.as_path()];
        // a link swapped between the two reads gives a mixed pair;
        // read again when the origin moved underneath
        let mut attempt = 0;
        let (cert, key, at) = loop {
            let before = origin(paths);
            let cert = read(paths[0]);
            let key = read(paths[1]);
            let after = origin(paths);
            attempt += 1;
            if before == after || attempt == 3 {
                break (cert, key, after);
            }
        };
        self.seen = at;
        let (mut config, validity) = server_from_pem_at(&cert?, &key?, now_unix())?;
        if !self.alpn.is_empty() {
            let alpn: Vec<&[u8]> = self.alpn.iter().map(Vec::as_slice).collect();
            config.set_alpn(&alpn);
        }
        self.current = Arc::new(config);
        self.validity = validity;
        Ok(())
    }

    /// Reload only if a link on either path now points elsewhere or
    /// a file was replaced since the last load attempt. `Ok(true)`
    /// means a new pair is current. A pair that failed to load is
    /// not retried until the files change again.
    ///
    /// # Errors
    /// See [`CertLoadError`].
    pub fn check_changed(&mut self) -> Result<bool, CertLoadError> {
        if origin([&self.cert_path, &self.key_path]) == self.seen {
            return Ok(false);
        }
        self.reload().map(|()| true)
    }
}
