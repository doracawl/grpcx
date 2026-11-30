//! Server certificates loaded from PEM files, and reloaded when the
//! files are replaced.
//!
//! The library installs no signal handler and runs no watcher: the
//! server calls [`ReloadableTls::reload`] on its own trigger (for
//! example SIGHUP after a certificate rotation) and may call
//! [`ReloadableTls::check_changed`] on a timer as a backstop.
//! Unix only: changes are detected through device and inode
//! numbers.
//! Connections hold the configuration they were created with, so
//! a reload affects only connections accepted afterwards.

use crate::TlsConfig;
use crate::pem_config::{CertLoadError, now_unix, server_from_pem_at};
use crate::tls_impl::ConfigInner;
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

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
    /// `notBefore` of a pair refused as not yet valid.
    retry_at: Option<i64>,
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
            retry_at: None,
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
        // recorded before validation: check_changed does not retry
        // a broken pair until its files change
        self.seen = at;
        self.retry_at = None;
        let loaded = server_from_pem_at(&cert?, &key?, now_unix());
        if let Err(CertLoadError::NotYetValid(t)) = loaded {
            self.retry_at = Some(t);
        }
        let (mut config, validity) = loaded?;
        if !self.alpn.is_empty() {
            let alpn: Vec<&[u8]> = self.alpn.iter().map(Vec::as_slice).collect();
            config.set_alpn(&alpn);
        }
        self.current = Arc::new(config);
        self.validity = validity;
        Ok(())
    }

    /// Reload only if a link on either path now points elsewhere or
    /// a file was replaced since the last load attempt, or if the
    /// last attempt found a pair not yet valid and its `notBefore`
    /// has now passed. `Ok(true)` means a new pair is current.
    ///
    /// The files' identity is recorded before the pair is
    /// validated, so any other failure (unreadable, malformed,
    /// mismatched key, expired) is not retried here until the
    /// files change again or [`reload`](Self::reload) is called.
    ///
    /// # Errors
    /// See [`CertLoadError`].
    pub fn check_changed(&mut self) -> Result<bool, CertLoadError> {
        let due = self.retry_at.is_some_and(|t| now_unix() >= t);
        if !due && origin([&self.cert_path, &self.key_path]) == self.seen {
            return Ok(false);
        }
        self.reload().map(|()| true)
    }
}

fn read(path: &Path) -> Result<Vec<u8>, CertLoadError> {
    std::fs::read(path).map_err(|e| CertLoadError::Read {
        path: path.to_path_buf(),
        kind: e.kind(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_not_yet_valid_pair_is_retried_once_due() {
        let params = rcgen::CertificateParams::new(vec!["relay.example".into()]).expect("params");
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("kp");
        let cert = params.self_signed(&kp).expect("cert");
        let dir = std::env::temp_dir().join(format!("grpcx-retry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (c, k) = (dir.join("c.pem"), dir.join("k.pem"));
        std::fs::write(&c, cert.pem()).expect("cert");
        std::fs::write(&k, kp.serialize_pem()).expect("key");
        let mut tls = ReloadableTls::from_files(&c, &k).expect("load");
        assert_eq!(tls.check_changed(), Ok(false));
        // as left by a load that found the pair not yet valid
        tls.retry_at = Some(now_unix() + 3600);
        assert_eq!(tls.check_changed(), Ok(false));
        tls.retry_at = Some(now_unix() - 1);
        assert_eq!(tls.check_changed(), Ok(true));
        assert_eq!(tls.retry_at, None);
        assert_eq!(tls.check_changed(), Ok(false));
        std::fs::remove_dir_all(&dir).expect("rm");
    }
}
