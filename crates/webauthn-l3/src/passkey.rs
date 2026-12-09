//! A registered credential as the relying party stores it.

use crate::Error;
use crate::ceremony::AuthenticationResult;
use crate::cose::CredentialPublicKey;
use alloc::string::String;
use alloc::vec::Vec;

/// A registered credential, as the relying party stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passkey {
    /// The credential ID.
    pub id: Vec<u8>,
    /// The public key.
    pub public_key: CredentialPublicKey,
    /// The stored signature counter.
    pub sign_count: u32,
    /// UV was set at registration or at a later login.
    pub user_verified: bool,
    /// BE, fixed at registration.
    pub backup_eligible: bool,
    /// BS as last seen.
    pub backup_state: bool,
    /// The user handle the credential was created for, when known.
    pub user_id: Option<Vec<u8>>,
    /// Transports the browser reported at registration.
    pub transports: Vec<String>,
}

impl Passkey {
    /// Build a passkey from stored parts, for credentials registered by
    /// other software. `cose_key` is the COSE_Key bytes (EC2 P-256 /
    /// P-384, OKP Ed25519 or RSA).
    ///
    /// # Errors
    /// The COSE key errors of [`CredentialPublicKey::from_cose`].
    pub fn from_parts(
        id: Vec<u8>,
        cose_key: &[u8],
        sign_count: u32,
        user_verified: bool,
        backup_eligible: bool,
        backup_state: bool,
    ) -> Result<Self, Error> {
        Ok(Passkey {
            id,
            public_key: CredentialPublicKey::from_cose(cose_key)?,
            sign_count,
            user_verified,
            backup_eligible,
            backup_state,
            user_id: None,
            transports: Vec::new(),
        })
    }

    /// Apply a login of this credential: the counter only moves forward,
    /// BS follows the authenticator, UV once seen stays recorded.
    /// Returns whether anything changed and should be stored again;
    /// `false` is not a failure (an authenticator that keeps no counter
    /// reports 0 every time). Results for other credentials are
    /// ignored.
    pub fn update(&mut self, r: &AuthenticationResult) -> bool {
        if r.credential_id != self.id {
            return false;
        }
        let before = self.clone();
        // compared with the stored value, not the one the login started
        // with: a slower parallel login must not move it back
        if r.sign_count > self.sign_count {
            self.sign_count = r.sign_count;
        }
        self.backup_state = r.backup_state;
        self.user_verified |= r.user_verified;
        *self != before
    }
}

