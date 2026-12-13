//! rustls-backed TLS configuration and connection state behind the
//! public TLS wrapper types.

use super::TlsError;
use crate::cert_verifier::{CertRejected, CertVerifier, PlatformVerifier, rejection_of};
use alloc::sync::Arc;
use alloc::vec::Vec;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, Error as RustlsError, RootCertStore,
    ServerConfig, ServerConnection,
};
use std::io::{Read, Write};

mod close;

/// `TlsConfig` inner. The client side carries the raw trust store
/// and ALPN list so we can rebuild a fresh `Arc<ClientConfig>` per
/// handshake (rustls's `ClientConfig` is immutable post-construction;
/// rebuilding lets `add_root_cert` work as an ergonomic setter on
/// the wrapper). A set `verifier` replaces the roots. The server side is `Arc<ServerConfig>` directly
/// since ALPN is mutable in place via `Arc::make_mut` and the cert
/// chain is set at construction.
#[derive(Clone)]
pub(super) enum ConfigInner {
    Client {
        roots: RootCertStore,
        verifier: Option<Arc<dyn CertVerifier>>,
        alpn: Vec<Vec<u8>>,
    },
    Server(Arc<ServerConfig>),
}

impl ConfigInner {
    pub(super) fn new_client() -> Self {
        ConfigInner::Client {
            roots: RootCertStore::empty(),
            verifier: None,
            alpn: Vec::new(),
        }
    }

    pub(super) fn new_server(
        cert_chain_der: &[&[u8]],
        private_key_der: &[u8],
    ) -> Result<Self, TlsError> {
        let certs: Vec<CertificateDer<'static>> = cert_chain_der
            .iter()
            .map(|der| CertificateDer::from(der.to_vec()))
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key_der.to_vec()));
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(map_rustls_error)?;
        Ok(ConfigInner::Server(Arc::new(config)))
    }

    pub(super) fn set_alpn(&mut self, protocols: &[&[u8]]) {
        let alpn: Vec<Vec<u8>> = protocols.iter().map(|p| p.to_vec()).collect();
        match self {
            ConfigInner::Client { alpn: a, .. } => *a = alpn,
            ConfigInner::Server(c) => Arc::make_mut(c).alpn_protocols = alpn,
        }
    }

    pub(super) fn add_root_cert(&mut self, cert_der: &[u8]) -> Result<(), TlsError> {
        match self {
            ConfigInner::Client { roots, .. } => {
                let cert = CertificateDer::from(cert_der.to_vec());
                roots.add(cert).map_err(|_| TlsError::BadCert)
            }
            ConfigInner::Server(_) => Err(TlsError::BadConfig),
        }
    }

    pub(super) fn set_cert_verifier(
        &mut self,
        verifier: Arc<dyn CertVerifier>,
    ) -> Result<(), TlsError> {
        match self {
            ConfigInner::Client { verifier: v, .. } => {
                *v = Some(verifier);
                Ok(())
            }
            ConfigInner::Server(_) => Err(TlsError::BadConfig),
        }
    }

    /// Build a fresh client config from the stored roots + ALPN.
    /// Called once per handshake on the client side.
    pub(crate) fn build_client_arc(&self) -> Result<Arc<ClientConfig>, TlsError> {
        self.build_client()
    }

    /// Crate-private accessor used by the `quic_handshake` module.
    pub(crate) fn server_arc_crate(&self) -> Result<Arc<ServerConfig>, TlsError> {
        self.server_arc()
    }

    fn build_client(&self) -> Result<Arc<ClientConfig>, TlsError> {
        match self {
            ConfigInner::Client {
                roots,
                verifier,
                alpn,
            } => {
                let builder = ClientConfig::builder();
                let mut config = match verifier {
                    Some(v) => builder
                        .dangerous()
                        .with_custom_certificate_verifier(Arc::new(PlatformVerifier::new(
                            v.clone(),
                        )))
                        .with_no_client_auth(),
                    None => builder
                        .with_root_certificates(roots.clone())
                        .with_no_client_auth(),
                };
                if !alpn.is_empty() {
                    config.alpn_protocols = alpn.clone();
                }
                Ok(Arc::new(config))
            }
            ConfigInner::Server(_) => Err(TlsError::BadConfig),
        }
    }

    fn server_arc(&self) -> Result<Arc<ServerConfig>, TlsError> {
        match self {
            ConfigInner::Server(c) => Ok(c.clone()),
            ConfigInner::Client { .. } => Err(TlsError::BadConfig),
        }
    }
}

/// Underlying rustls connection — boxed so the wrapper is one
/// pointer wide and the enum discriminant stays cheap.
pub(super) enum ConnInner {
    Client(Box<ClientConnection>),
    Server(Box<ServerConnection>),
}

impl ConnInner {
    pub(super) fn new_client(config: &ConfigInner, server_name: &str) -> Result<Self, TlsError> {
        let client = config.build_client()?;
        let name =
            ServerName::try_from(server_name.to_string()).map_err(|_| TlsError::BadConfig)?;
        let conn = ClientConnection::new(client, name).map_err(map_rustls_error)?;
        Ok(ConnInner::Client(Box::new(conn)))
    }

    pub(super) fn new_server(config: &ConfigInner) -> Result<Self, TlsError> {
        let server = config.server_arc()?;
        let conn = ServerConnection::new(server).map_err(map_rustls_error)?;
        Ok(ConnInner::Server(Box::new(conn)))
    }

    /// Drain any pending TLS records the rustls state machine
    /// wants to send (handshake messages and / or app-data writes
    /// queued via `Writer`). Returns the bytes in wire order.
    pub(super) fn take_wire_bytes(&mut self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        self.with_conn_mut(|conn| {
            while conn.wants_write() {
                let _ = conn.write_tls(&mut out);
            }
        });
        out
    }

    /// Feed `bytes` from the wire into the rustls state machine,
    /// then run one `process_new_packets`. Bytes are read in one
    /// call (rustls handles partial records internally on the next
    /// feed).
    pub(super) fn feed_wire_bytes(&mut self, bytes: &[u8]) -> Result<(), TlsError> {
        self.feed_wire_bytes_noting(bytes, &mut None)
    }

    /// [`Self::feed_wire_bytes`], recording a certificate verifier's
    /// refusal in `rejection`.
    pub(super) fn feed_wire_bytes_noting(
        &mut self,
        mut bytes: &[u8],
        rejection: &mut Option<CertRejected>,
    ) -> Result<(), TlsError> {
        self.with_conn_mut(|conn| {
            while !bytes.is_empty() {
                let n = conn.read_tls(&mut bytes).map_err(|_| TlsError::BadRecord)?;
                if n == 0 {
                    break;
                }
                conn.process_new_packets().map_err(|e| {
                    *rejection = rejection_of(&e);
                    map_rustls_error(e)
                })?;
            }
            Ok(())
        })
    }

    pub(super) fn is_complete(&self) -> bool {
        !match self {
            ConnInner::Client(c) => c.is_handshaking(),
            ConnInner::Server(c) => c.is_handshaking(),
        }
    }

    pub(super) fn promote_to_connection(self) -> Result<super::TlsConnection, TlsError> {
        if !self.is_complete() {
            return Err(TlsError::BadHandshake);
        }
        Ok(super::TlsConnection { inner: self })
    }

    pub(super) fn encrypt_app_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TlsError> {
        // Interleave plaintext writes with wire drains: rustls caps
        // its sendable-plaintext buffer (`set_buffer_limit`, default
        // 64 KiB), and a write of a larger chunk FAILS unless
        // `write_tls` is drained between writes (tonic-TLS interop
        // gate, 64 KiB unary).
        let mut wire: Vec<u8> = Vec::new();
        let mut off = 0;
        while off < plaintext.len() {
            let n = self.with_conn_mut(|conn| {
                conn.writer()
                    .write(&plaintext[off..])
                    .map_err(|_| TlsError::Internal)
            })?;
            off += n;
            let chunk = self.take_wire_bytes();
            if n == 0 && chunk.is_empty() {
                // no progress in either direction: stuck
                return Err(TlsError::Internal);
            }
            wire.extend_from_slice(&chunk);
        }
        wire.extend_from_slice(&self.take_wire_bytes());
        Ok(wire)
    }

    pub(super) fn decrypt_app_data(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, TlsError> {
        // Interleave wire feeds with plaintext drains: the received-
        // plaintext buffer is capped like the send side, and
        // `feed_wire_bytes`'s break-on-zero would silently DROP the
        // unconsumed rest of a large burst (same interop finding).
        let mut bytes = ciphertext;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let fed = self.with_conn_mut(|conn| {
                let mut fed = 0usize;
                while !bytes.is_empty() {
                    // A full deframer surfaces as a
                    // read_tls Err (not Ok(0)) — soft-
                    // break to the plaintext drain and
                    // resume; the no-progress guard
                    // below catches genuine failures.
                    let Ok(n) = conn.read_tls(&mut bytes) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    fed += n;
                    conn.process_new_packets().map_err(map_rustls_error)?;
                }
                Ok::<usize, TlsError>(fed)
            })?;
            let drained = self.with_conn_mut(|conn| {
                let mut drained = 0usize;
                let mut buf = [0u8; 4096];
                loop {
                    match conn.reader().read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            out.extend_from_slice(&buf[..n]);
                            drained += n;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => return Err(TlsError::Internal),
                    }
                }
                Ok::<usize, TlsError>(drained)
            })?;
            if bytes.is_empty() {
                break;
            }
            if fed == 0 && drained == 0 {
                // Wire bytes left but no progress.
                return Err(TlsError::BadRecord);
            }
        }
        Ok(out)
    }

    pub(super) fn key_update(&mut self) -> Result<(), TlsError> {
        self.with_conn_mut(|conn| conn.refresh_traffic_keys().map_err(map_rustls_error))
    }

    pub(super) fn alpn_protocol(&self) -> Option<Vec<u8>> {
        match self {
            ConnInner::Client(c) => c.alpn_protocol().map(|p| p.to_vec()),
            ConnInner::Server(c) => c.alpn_protocol().map(|p| p.to_vec()),
        }
    }

    fn with_conn_mut<R>(&mut self, f: impl FnOnce(&mut dyn ConnAccess) -> R) -> R {
        match self {
            ConnInner::Client(c) => f(&mut ClientAccess(c)),
            ConnInner::Server(c) => f(&mut ServerAccess(c)),
        }
    }
}

/// Common operations rustls's `ClientConnection` / `ServerConnection`
/// share — `Connection` trait isn't quite enough (it gives us
/// `is_handshaking` / `process_new_packets` / `wants_write` but not
/// generic-`io` `read_tls` / `write_tls` / `writer` / `reader` /
/// `refresh_traffic_keys` in one trait), so we surface them through
/// our own erased trait that the worker closure receives.
pub(super) trait ConnAccess {
    fn wants_write(&self) -> bool;
    fn write_tls(&mut self, out: &mut Vec<u8>) -> std::io::Result<usize>;
    fn read_tls(&mut self, reader: &mut &[u8]) -> std::io::Result<usize>;
    fn process_new_packets(&mut self) -> Result<rustls::IoState, RustlsError>;
    fn writer(&mut self) -> rustls::Writer<'_>;
    fn reader(&mut self) -> rustls::Reader<'_>;
    fn refresh_traffic_keys(&mut self) -> Result<(), RustlsError>;
    fn send_close_notify(&mut self);
}

struct ClientAccess<'a>(&'a mut Box<ClientConnection>);
struct ServerAccess<'a>(&'a mut Box<ServerConnection>);

macro_rules! impl_conn_access {
    ($ty:ident) => {
        impl ConnAccess for $ty<'_> {
            fn wants_write(&self) -> bool {
                self.0.wants_write()
            }
            fn write_tls(&mut self, out: &mut Vec<u8>) -> std::io::Result<usize> {
                let mut w: &mut dyn Write = out;
                self.0.write_tls(&mut w)
            }
            fn read_tls(&mut self, reader: &mut &[u8]) -> std::io::Result<usize> {
                let mut r: &mut dyn Read = reader;
                self.0.read_tls(&mut r)
            }
            fn process_new_packets(&mut self) -> Result<rustls::IoState, RustlsError> {
                self.0.process_new_packets()
            }
            fn writer(&mut self) -> rustls::Writer<'_> {
                let conn: &mut ConnectionCommon<_> = &mut self.0;
                conn.writer()
            }
            fn reader(&mut self) -> rustls::Reader<'_> {
                let conn: &mut ConnectionCommon<_> = &mut self.0;
                conn.reader()
            }
            fn refresh_traffic_keys(&mut self) -> Result<(), RustlsError> {
                self.0.refresh_traffic_keys()
            }
            fn send_close_notify(&mut self) {
                self.0.send_close_notify();
            }
        }
    };
}
impl_conn_access!(ClientAccess);
impl_conn_access!(ServerAccess);

pub(crate) fn map_rustls_error(err: RustlsError) -> TlsError {
    match err {
        RustlsError::InappropriateMessage { .. }
        | RustlsError::InappropriateHandshakeMessage { .. } => TlsError::BadHandshake,
        RustlsError::AlertReceived(_) => TlsError::BadHandshake,
        RustlsError::DecryptError => TlsError::BadMac,
        RustlsError::InvalidMessage(_) => TlsError::BadRecord,
        RustlsError::InvalidCertificate(_) | RustlsError::PeerIncompatible(_) => TlsError::BadCert,
        _ => TlsError::Internal,
    }
}
