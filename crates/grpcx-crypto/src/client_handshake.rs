//! The client side of the TLS 1.3 connection wrapper.

use crate::{CertRejected, TlsConfig, TlsConnection, TlsError, tls_impl};
use alloc::vec::Vec;

/// In-progress TLS 1.3 client handshake. Drives the handshake state
/// machine by alternately taking outbound handshake bytes and feeding
/// inbound ones until it transitions into a [`TlsConnection`].
pub struct ClientHandshake {
    inner: tls_impl::ConnInner,
    rejection: Option<CertRejected>,
}

impl ClientHandshake {
    /// Begin a handshake against `server_name`.
    pub fn new(config: &TlsConfig, server_name: &str) -> Result<Self, TlsError> {
        Ok(Self {
            inner: tls_impl::ConnInner::new_client(&config.inner, server_name)?,
            rejection: None,
        })
    }
    /// Drain pending outbound handshake bytes.
    pub fn take_handshake_bytes(&mut self) -> Vec<u8> {
        self.inner.take_wire_bytes()
    }
    /// Feed inbound handshake bytes from the peer.
    pub fn process_handshake_bytes(&mut self, bytes: &[u8]) -> Result<(), TlsError> {
        self.inner
            .feed_wire_bytes_noting(bytes, &mut self.rejection)
    }
    /// The reason the config's [`crate::CertVerifier`] gave for
    /// refusing the server's chain, once a feed has failed with
    /// [`TlsError::BadCert`] because of it.
    pub fn cert_rejection(&self) -> Option<&CertRejected> {
        self.rejection.as_ref()
    }
    /// `true` once the handshake has completed —
    /// [`into_connection`](Self::into_connection) will succeed.
    /// (`into_connection` consumes self even on failure, so a
    /// network-driven loop needs this query to know when to
    /// promote.)
    pub fn is_complete(&self) -> bool {
        self.inner.is_complete()
    }
    /// If the handshake has completed, consume self and return the
    /// established connection.
    pub fn into_connection(self) -> Result<TlsConnection, TlsError> {
        self.inner.promote_to_connection()
    }
}
