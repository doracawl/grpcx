//! Challenges and the options JSON a relying party sends: the input of
//! `PublicKeyCredential.parseCreationOptionsFromJSON()` and
//! `parseRequestOptionsFromJSON()` (WebAuthn §5.1.9, §5.1.10).

use crate::cose::CoseAlgorithm;
use crate::json::write_str;
use crate::{Error, MIN_CHALLENGE_LEN, b64url};
use alloc::string::String;
use alloc::vec::Vec;
use ring::rand::{SecureRandom, SystemRandom};

/// `N` bytes from the system random source.
///
/// # Errors
/// [`Error::Random`] if the source fails.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| Error::Random)?;
    Ok(out)
}

/// A fresh 32-byte challenge.
///
/// # Errors
/// [`Error::Random`].
pub fn new_challenge() -> Result<[u8; 32], Error> {
    random_bytes()
}

/// A fresh 64-byte user handle, the size §14.6.1 recommends.
///
/// # Errors
/// [`Error::Random`].
pub fn new_user_handle() -> Result<[u8; 64], Error> {
    random_bytes()
}

/// `userVerification`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserVerification {
    /// `"required"`: the ceremony fails without UV.
    Required,
    /// `"preferred"`.
    Preferred,
    /// `"discouraged"`.
    Discouraged,
}

impl UserVerification {
    /// The JSON string value.
    pub const fn as_str(self) -> &'static str {
        match self {
            UserVerification::Required => "required",
            UserVerification::Preferred => "preferred",
            UserVerification::Discouraged => "discouraged",
        }
    }

    /// The value named `s`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "required" => Some(UserVerification::Required),
            "preferred" => Some(UserVerification::Preferred),
            "discouraged" => Some(UserVerification::Discouraged),
            _ => None,
        }
    }
}

/// `authenticatorSelection.residentKey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResidentKey {
    /// `"required"`.
    Required,
    /// `"preferred"`.
    Preferred,
    /// `"discouraged"`.
    Discouraged,
}

/// A `PublicKeyCredentialDescriptorJSON`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialDescriptor {
    /// The credential ID.
    pub id: Vec<u8>,
    /// Transport hints; empty leaves them out.
    pub transports: Vec<String>,
}

/// `PublicKeyCredentialCreationOptionsJSON`. `attestation` is always
/// `"none"`: attestation certificate chains are not verified here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreationOptions {
    /// `rp.id`.
    pub rp_id: String,
    /// `rp.name`.
    pub rp_name: String,
    /// `user.id`, 1 to 64 bytes.
    pub user_id: Vec<u8>,
    /// `user.name`.
    pub user_name: String,
    /// `user.displayName`.
    pub user_display_name: String,
    /// `challenge`, 16 bytes or more.
    pub challenge: Vec<u8>,
    /// `pubKeyCredParams`, most preferred first.
    pub algorithms: Vec<CoseAlgorithm>,
    /// `timeout` in milliseconds.
    pub timeout_ms: Option<u32>,
    /// `excludeCredentials`.
    pub exclude_credentials: Vec<CredentialDescriptor>,
    /// `authenticatorSelection.residentKey`.
    pub resident_key: ResidentKey,
    /// `authenticatorSelection.userVerification`.
    pub user_verification: UserVerification,
}

/// `PublicKeyCredentialRequestOptionsJSON`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestOptions {
    /// `rpId`.
    pub rp_id: String,
    /// `challenge`, 16 bytes or more.
    pub challenge: Vec<u8>,
    /// `timeout` in milliseconds.
    pub timeout_ms: Option<u32>,
    /// `allowCredentials`; empty asks for a discoverable credential.
    pub allow_credentials: Vec<CredentialDescriptor>,
    /// `userVerification`.
    pub user_verification: UserVerification,
}

fn member(out: &mut String, name: &str) {
    if !out.ends_with('{') {
        out.push(',');
    }
    write_str(out, name);
    out.push(':');
}

fn descriptors(out: &mut String, list: &[CredentialDescriptor]) {
    out.push('[');
    for (i, d) in list.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"type\":\"public-key\",\"id\":");
        write_str(out, &b64url::encode(&d.id));
        if !d.transports.is_empty() {
            out.push_str(",\"transports\":[");
            for (j, t) in d.transports.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                write_str(out, t);
            }
            out.push(']');
        }
        out.push('}');
    }
    out.push(']');
}

impl CreationOptions {
    /// The JSON text.
    ///
    /// # Errors
    /// [`Error::ChallengeTooShort`], [`Error::UserId`] for a user ID
    /// that is empty or longer than 64 bytes.
    pub fn to_json(&self) -> Result<String, Error> {
        if self.challenge.len() < MIN_CHALLENGE_LEN {
            return Err(Error::ChallengeTooShort);
        }
        if !(1..=64).contains(&self.user_id.len()) {
            return Err(Error::UserId);
        }
        let mut o = String::from("{");
        member(&mut o, "rp");
        o.push_str("{\"id\":");
        write_str(&mut o, &self.rp_id);
        o.push_str(",\"name\":");
        write_str(&mut o, &self.rp_name);
        o.push('}');
        member(&mut o, "user");
        o.push_str("{\"id\":");
        write_str(&mut o, &b64url::encode(&self.user_id));
        o.push_str(",\"name\":");
        write_str(&mut o, &self.user_name);
        o.push_str(",\"displayName\":");
        write_str(&mut o, &self.user_display_name);
        o.push('}');
        member(&mut o, "challenge");
        write_str(&mut o, &b64url::encode(&self.challenge));
        member(&mut o, "pubKeyCredParams");
        o.push('[');
        for (i, a) in self.algorithms.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            o.push_str(&alloc::format!(
                "{{\"type\":\"public-key\",\"alg\":{}}}",
                a.id()
            ));
        }
        o.push(']');
        if let Some(t) = self.timeout_ms {
            member(&mut o, "timeout");
            o.push_str(&alloc::format!("{t}"));
        }
        member(&mut o, "excludeCredentials");
        descriptors(&mut o, &self.exclude_credentials);
        member(&mut o, "authenticatorSelection");
        let (rk, require) = match self.resident_key {
            ResidentKey::Required => ("required", true),
            ResidentKey::Preferred => ("preferred", false),
            ResidentKey::Discouraged => ("discouraged", false),
        };
        o.push_str(&alloc::format!(
            "{{\"residentKey\":\"{rk}\",\"requireResidentKey\":{require},\"userVerification\":\"{}\"}}",
            self.user_verification.as_str()
        ));
        member(&mut o, "attestation");
        o.push_str("\"none\"");
        o.push('}');
        Ok(o)
    }
}

impl RequestOptions {
    /// The JSON text.
    ///
    /// # Errors
    /// [`Error::ChallengeTooShort`].
    pub fn to_json(&self) -> Result<String, Error> {
        if self.challenge.len() < MIN_CHALLENGE_LEN {
            return Err(Error::ChallengeTooShort);
        }
        let mut o = String::from("{");
        member(&mut o, "challenge");
        write_str(&mut o, &b64url::encode(&self.challenge));
        if let Some(t) = self.timeout_ms {
            member(&mut o, "timeout");
            o.push_str(&alloc::format!("{t}"));
        }
        member(&mut o, "rpId");
        write_str(&mut o, &self.rp_id);
        member(&mut o, "allowCredentials");
        descriptors(&mut o, &self.allow_credentials);
        member(&mut o, "userVerification");
        write_str(&mut o, self.user_verification.as_str());
        o.push('}');
        Ok(o)
    }
}
