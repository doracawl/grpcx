//! A client-side hook that hands the server's certificate chain to
//! the platform (the iOS or Android trust store, a pinning policy)
//! instead of checking it against the built-in root store.

use crate::{TlsConfig, TlsError};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as RustlsError, OtherError};

/// Judges whether a server's certificate chain is trusted for a
/// server name.
///
/// Set on a client config with [`TlsConfig::set_cert_verifier`]; it
/// then replaces the root-store path validation and the hostname
/// check. The handshake signature (TLS 1.3 `CertificateVerify`, made
/// with the leaf's key) is still checked by this crate, so a verifier
/// that accepts a chain does not let a server that lacks the leaf's
/// private key through.
///
/// Any `Fn(&[&[u8]], &str) -> Result<(), CertRejected> + Send + Sync`
/// closure is a verifier.
pub trait CertVerifier: Send + Sync {
    /// `chain` is the DER certificates the server sent, leaf first;
    /// `server_name` is the name the client connects to (a DNS name,
    /// or an IP address in text form).
    ///
    /// # Errors
    /// [`CertRejected`] with the reason the chain is not trusted.
    fn verify(&self, chain: &[&[u8]], server_name: &str) -> Result<(), CertRejected>;
}

impl<F> CertVerifier for F
where
    F: Fn(&[&[u8]], &str) -> Result<(), CertRejected> + Send + Sync,
{
    fn verify(&self, chain: &[&[u8]], server_name: &str) -> Result<(), CertRejected> {
        self(chain, server_name)
    }
}

/// A [`CertVerifier`]'s refusal, carrying its reason. The handshake
/// fails with [`TlsError::BadCert`]; the reason is read back with
/// [`crate::ClientHandshake::cert_rejection`] or
/// [`crate::quic_handshake::QuicEndpoint::cert_rejection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRejected(pub String);

impl core::fmt::Display for CertRejected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "certificate rejected: {}", self.0)
    }
}

impl std::error::Error for CertRejected {}

impl TlsConfig {
    /// Judge server certificate chains with `verifier` instead of the
    /// root trust store; roots added with [`Self::add_root_cert`] are
    /// then not consulted. Replaces a verifier set before.
    ///
    /// # Errors
    /// [`TlsError::BadConfig`] on a server config.
    pub fn set_cert_verifier(&mut self, verifier: Arc<dyn CertVerifier>) -> Result<(), TlsError> {
        self.inner.set_cert_verifier(verifier)
    }
}

/// The reason a [`CertVerifier`] gave, when `err` is its refusal.
pub(crate) fn rejection_of(err: &RustlsError) -> Option<CertRejected> {
    match err {
        RustlsError::InvalidCertificate(CertificateError::Other(OtherError(e))) => {
            e.downcast_ref::<CertRejected>().cloned()
        }
        _ => None,
    }
}

/// The rustls side of a [`CertVerifier`]: chain trust goes to the
/// platform, handshake signatures stay with the ring provider.
pub(crate) struct PlatformVerifier {
    verifier: Arc<dyn CertVerifier>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PlatformVerifier {
    pub(crate) fn new(verifier: Arc<dyn CertVerifier>) -> Self {
        Self {
            verifier,
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl core::fmt::Debug for PlatformVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PlatformVerifier")
    }
}

impl ServerCertVerifier for PlatformVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let mut chain: Vec<&[u8]> = Vec::with_capacity(1 + intermediates.len());
        chain.push(end_entity.as_ref());
        chain.extend(intermediates.iter().map(|c| c.as_ref()));
        match self.verifier.verify(&chain, &server_name.to_str()) {
            Ok(()) => Ok(ServerCertVerified::assertion()),
            Err(rejected) => Err(RustlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(rejected)),
            ))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
