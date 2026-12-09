//! Authenticator data (WebAuthn §6.1) and attested credential data
//! (§6.5.1).

use crate::Error;
use crate::cbor::{self, Value};
use crate::cose::CredentialPublicKey;

/// Longest credential ID accepted (§6.5.1, §7.1).
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;
const FIXED_LEN: usize = 37;

/// The flags byte of the authenticator data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flags(pub u8);

impl Flags {
    /// User present (bit 0).
    pub const UP: u8 = 0x01;
    /// User verified (bit 2).
    pub const UV: u8 = 0x04;
    /// Backup eligible (bit 3).
    pub const BE: u8 = 0x08;
    /// Backup state (bit 4).
    pub const BS: u8 = 0x10;
    /// Attested credential data included (bit 6).
    pub const AT: u8 = 0x40;
    /// Extension data included (bit 7).
    pub const ED: u8 = 0x80;

    /// UP is set.
    pub fn user_present(self) -> bool {
        self.0 & Self::UP != 0
    }
    /// UV is set.
    pub fn user_verified(self) -> bool {
        self.0 & Self::UV != 0
    }
    /// BE is set.
    pub fn backup_eligible(self) -> bool {
        self.0 & Self::BE != 0
    }
    /// BS is set.
    pub fn backup_state(self) -> bool {
        self.0 & Self::BS != 0
    }
    /// AT is set.
    pub fn attested_credential_data(self) -> bool {
        self.0 & Self::AT != 0
    }
    /// ED is set.
    pub fn extension_data(self) -> bool {
        self.0 & Self::ED != 0
    }
}

/// Attested credential data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedCredentialData<'a> {
    /// The authenticator's AAGUID.
    pub aaguid: [u8; 16],
    /// The credential ID, at most 1023 bytes.
    pub credential_id: &'a [u8],
    /// The credential public key.
    pub public_key: CredentialPublicKey,
    /// The COSE_Key bytes the public key was read from.
    pub public_key_cose: &'a [u8],
}

/// Parsed authenticator data, borrowing from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorData<'a> {
    /// SHA-256 of the RP ID the authenticator scoped the credential to.
    pub rp_id_hash: [u8; 32],
    /// The flags byte.
    pub flags: Flags,
    /// The signature counter.
    pub sign_count: u32,
    /// Present exactly when the AT flag is set.
    pub attested_credential_data: Option<AttestedCredentialData<'a>>,
    /// The extension outputs, a CBOR map; present exactly when the ED
    /// flag is set.
    pub extensions: Option<&'a [u8]>,
}

impl<'a> AuthenticatorData<'a> {
    /// Parse `bytes`. The AT and ED flags must agree with what follows
    /// the fixed 37 bytes, and nothing may follow the last part.
    ///
    /// # Errors
    /// [`Error::AuthenticatorData`] for a bad layout,
    /// [`Error::CredentialIdTooLong`], or a COSE key error from
    /// [`CredentialPublicKey::from_cbor`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < FIXED_LEN {
            return Err(Error::AuthenticatorData);
        }
        let flags = Flags(bytes[32]);
        let mut rest = &bytes[FIXED_LEN..];
        let attested = if flags.attested_credential_data() {
            let (acd, after) = attested(rest)?;
            rest = after;
            Some(acd)
        } else {
            None
        };
        let extensions = if flags.extension_data() {
            let (v, used) = cbor::decode_prefix(rest).map_err(|_| Error::AuthenticatorData)?;
            if !matches!(v, Value::Map(_)) || used != rest.len() {
                return Err(Error::AuthenticatorData);
            }
            Some(rest)
        } else {
            if !rest.is_empty() {
                return Err(Error::AuthenticatorData);
            }
            None
        };
        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&bytes[..32]);
        Ok(AuthenticatorData {
            rp_id_hash,
            flags,
            sign_count: u32::from_be_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]),
            attested_credential_data: attested,
            extensions,
        })
    }
}

fn attested(b: &[u8]) -> Result<(AttestedCredentialData<'_>, &[u8]), Error> {
    if b.len() < 18 {
        return Err(Error::AuthenticatorData);
    }
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&b[..16]);
    let id_len = usize::from(u16::from_be_bytes([b[16], b[17]]));
    if id_len > MAX_CREDENTIAL_ID_LEN {
        return Err(Error::CredentialIdTooLong);
    }
    let rest = &b[18..];
    // an empty ID could not be named in allowCredentials
    if id_len == 0 || rest.len() < id_len {
        return Err(Error::AuthenticatorData);
    }
    let (credential_id, rest) = rest.split_at(id_len);
    let (key, used) = cbor::decode_prefix(rest)?;
    let public_key = CredentialPublicKey::from_cbor(&key)?;
    let (public_key_cose, rest) = rest.split_at(used);
    Ok((
        AttestedCredentialData {
            aaguid,
            credential_id,
            public_key,
            public_key_cose,
        },
        rest,
    ))
}
