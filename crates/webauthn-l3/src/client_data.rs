//! `CollectedClientData` (WebAuthn §5.8.1) and the checks both
//! ceremonies make on it.

use crate::json::{self, Value};
use crate::{Error, b64url};
use alloc::string::String;

/// The members of `clientDataJSON` the relying party checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedClientData {
    /// `type`.
    pub type_: String,
    /// `challenge`, still base64url-encoded.
    pub challenge: String,
    /// `origin`.
    pub origin: String,
    /// `crossOrigin`, when present.
    pub cross_origin: Option<bool>,
    /// `topOrigin`, when present.
    pub top_origin: Option<String>,
}

impl CollectedClientData {
    /// Parse `clientDataJSON`. A leading UTF-8 byte order mark is
    /// dropped, as UTF-8 decode does. Members other than these five are
    /// allowed and ignored.
    ///
    /// # Errors
    /// [`Error::ClientDataJson`] if the bytes are not one JSON object
    /// with string `type`, `challenge` and `origin`, an optional boolean
    /// `crossOrigin` and an optional string `topOrigin`.
    pub fn parse(client_data_json: &[u8]) -> Result<Self, Error> {
        let text = client_data_json
            .strip_prefix(b"\xEF\xBB\xBF")
            .unwrap_or(client_data_json);
        let v = json::parse_object(text).ok_or(Error::ClientDataJson)?;
        let text = |name| match v.get(name) {
            Some(Value::Str(s)) => Ok(s.clone()),
            _ => Err(Error::ClientDataJson),
        };
        let cross_origin = match v.get("crossOrigin") {
            None => None,
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => return Err(Error::ClientDataJson),
        };
        let top_origin = match v.get("topOrigin") {
            None => None,
            Some(Value::Str(s)) => Some(s.clone()),
            Some(_) => return Err(Error::ClientDataJson),
        };
        Ok(CollectedClientData {
            type_: text("type")?,
            challenge: text("challenge")?,
            origin: text("origin")?,
            cross_origin,
            top_origin,
        })
    }

    /// The client data checks of §7.1 and §7.2: `type`, the
    /// challenge, the origin, and for a call from a cross-origin iframe
    /// the top origin.
    ///
    /// A cross-origin call (`crossOrigin: true`) is accepted only with a
    /// `topOrigin` listed in `top_origins`; a `topOrigin` without
    /// `crossOrigin: true` is refused. An empty `top_origins` refuses
    /// every cross-origin call.
    ///
    /// # Errors
    /// [`Error::ClientDataType`], [`Error::Challenge`],
    /// [`Error::Origin`] or [`Error::TopOrigin`].
    pub fn check(
        &self,
        expected_type: &str,
        challenge: &[u8],
        origins: &[String],
        top_origins: &[String],
    ) -> Result<(), Error> {
        if self.type_ != expected_type {
            return Err(Error::ClientDataType);
        }
        if !constant_time_eq(
            self.challenge.as_bytes(),
            b64url::encode(challenge).as_bytes(),
        ) {
            return Err(Error::Challenge);
        }
        if !origins.contains(&self.origin) {
            return Err(Error::Origin);
        }
        match (self.cross_origin, &self.top_origin) {
            (None | Some(false), None) => Ok(()),
            (Some(true), Some(top)) if top_origins.iter().any(|o| o == top) => Ok(()),
            _ => Err(Error::TopOrigin),
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
