//! The attestation object (WebAuthn §6.5.4) and the two statement
//! formats verified here: `none` (§8.7) and self attestation in
//! `packed` (§8.2).

use crate::Error;
use crate::cbor::{self, Value};
use crate::cose::CredentialPublicKey;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The kind of attestation a registration carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationType {
    /// Format `none`: no attestation.
    None,
    /// Format `packed` without a certificate chain: signed by the
    /// credential key itself.
    SelfAttestation,
}

/// An attestation object split into its three members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationObject<'a> {
    /// `fmt`.
    pub fmt: &'a str,
    /// `attStmt`, decoded.
    pub att_stmt: Value<'a>,
    /// `authData`, raw.
    pub auth_data: &'a [u8],
}

impl<'a> AttestationObject<'a> {
    /// Decode `bytes`. Members other than `fmt`,
    /// `attStmt` and `authData` are ignored.
    ///
    /// # Errors
    /// [`Error::Cbor`] for malformed CBOR or trailing bytes,
    /// [`Error::AttestationObject`] for a missing or mistyped member.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let v = cbor::decode(bytes)?;
        let fmt = v
            .get_text("fmt")
            .and_then(Value::as_text)
            .ok_or(Error::AttestationObject)?;
        let auth_data = v
            .get_text("authData")
            .and_then(Value::as_bytes)
            .ok_or(Error::AttestationObject)?;
        let att_stmt = v.get_text("attStmt").ok_or(Error::AttestationObject)?;
        if !matches!(att_stmt, Value::Map(_)) {
            return Err(Error::AttestationObject);
        }
        Ok(AttestationObject {
            fmt,
            att_stmt: att_stmt.clone(),
            auth_data,
        })
    }

    /// Verify the statement for a credential whose
    /// key is `credential_key`, over `authData || client_data_hash`.
    ///
    /// `none` must have an empty statement. `packed` must hold exactly
    /// `alg` and `sig`, `alg` must be the credential key's algorithm,
    /// and `sig` must verify with that key. Every other format, and
    /// `packed` with `x5c`, returns [`Error::UnsupportedAttestation`]
    /// rather than being treated as `none`.
    ///
    /// # Errors
    /// [`Error::UnsupportedAttestation`],
    /// [`Error::AttestationStatement`],
    /// [`Error::AttestationAlgorithmMismatch`] or [`Error::Signature`].
    pub fn verify(
        &self,
        credential_key: &CredentialPublicKey,
        client_data_hash: &[u8; 32],
    ) -> Result<AttestationType, Error> {
        let stmt = self.att_stmt.as_map().ok_or(Error::AttestationStatement)?;
        match self.fmt {
            "none" => {
                if !stmt.is_empty() {
                    return Err(Error::AttestationStatement);
                }
                Ok(AttestationType::None)
            }
            "packed" => {
                if self.att_stmt.get_text("x5c").is_some() {
                    return Err(Error::UnsupportedAttestation("packed with x5c".to_string()));
                }
                if self.att_stmt.get_text("ecdaaKeyId").is_some() {
                    return Err(Error::UnsupportedAttestation(
                        "packed with ecdaaKeyId".to_string(),
                    ));
                }
                let alg = self
                    .att_stmt
                    .get_text("alg")
                    .and_then(Value::as_i64)
                    .ok_or(Error::AttestationStatement)?;
                let sig = self
                    .att_stmt
                    .get_text("sig")
                    .and_then(Value::as_bytes)
                    .ok_or(Error::AttestationStatement)?;
                if stmt.len() != 2 {
                    return Err(Error::AttestationStatement);
                }
                if alg != credential_key.algorithm().id() {
                    return Err(Error::AttestationAlgorithmMismatch);
                }
                let mut signed = Vec::with_capacity(self.auth_data.len() + 32);
                signed.extend_from_slice(self.auth_data);
                signed.extend_from_slice(client_data_hash);
                credential_key.verify(&signed, sig)?;
                Ok(AttestationType::SelfAttestation)
            }
            other => Err(Error::UnsupportedAttestation(String::from(other))),
        }
    }
}
