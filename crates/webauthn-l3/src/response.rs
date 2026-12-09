//! Reading the JSON a browser produces with `PublicKeyCredential.toJSON()`
//! (WebAuthn §5.1, `RegistrationResponseJSON` and
//! `AuthenticationResponseJSON`).

use crate::assertion::AssertionResponse;
use crate::json::{self, Value};
use crate::registration::RegistrationResponse;
use crate::{Error, b64url};
use alloc::string::String;
use alloc::vec::Vec;

fn str_member<'v>(v: &'v Value, name: &str) -> Result<&'v str, Error> {
    match v.get(name) {
        Some(Value::Str(s)) => Ok(s),
        _ => Err(Error::ResponseJson),
    }
}

fn b64_member(v: &Value, name: &str) -> Result<Vec<u8>, Error> {
    b64url::decode(str_member(v, name)?)
}

// `id`, `rawId` and `type` agree; returns `rawId` and `response`
fn envelope(input: &[u8]) -> Result<(Vec<u8>, Value), Error> {
    let v = json::parse_object(input).ok_or(Error::ResponseJson)?;
    if str_member(&v, "type")? != "public-key" {
        return Err(Error::ResponseJson);
    }
    let raw_id = b64_member(&v, "rawId")?;
    if b64_member(&v, "id")? != raw_id {
        return Err(Error::ResponseJson);
    }
    let Some(Value::Object(members)) = v.get("response") else {
        return Err(Error::ResponseJson);
    };
    Ok((raw_id, Value::Object(members.clone())))
}

impl RegistrationResponse {
    /// Read a `RegistrationResponseJSON`. `id` must encode the same
    /// bytes as `rawId`, and `type` must be `public-key`.
    ///
    /// # Errors
    /// [`Error::ResponseJson`] or [`Error::Base64`].
    pub fn from_json(input: &[u8]) -> Result<Self, Error> {
        let (raw_id, r) = envelope(input)?;
        let transports = match r.get("transports") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|t| match t {
                    Value::Str(s) => Ok(s.clone()),
                    _ => Err(Error::ResponseJson),
                })
                .collect::<Result<Vec<String>, Error>>()?,
            Some(_) => return Err(Error::ResponseJson),
        };
        Ok(RegistrationResponse {
            raw_id,
            client_data_json: b64_member(&r, "clientDataJSON")?,
            attestation_object: b64_member(&r, "attestationObject")?,
            transports,
        })
    }
}

impl AssertionResponse {
    /// Read an `AuthenticationResponseJSON`. `userHandle` may be absent
    /// or `null`.
    ///
    /// # Errors
    /// [`Error::ResponseJson`] or [`Error::Base64`].
    pub fn from_json(input: &[u8]) -> Result<Self, Error> {
        let (raw_id, r) = envelope(input)?;
        let user_handle = match r.get("userHandle") {
            None | Some(Value::Null) => None,
            Some(Value::Str(s)) => Some(b64url::decode(s)?),
            Some(_) => return Err(Error::ResponseJson),
        };
        Ok(AssertionResponse {
            raw_id,
            client_data_json: b64_member(&r, "clientDataJSON")?,
            authenticator_data: b64_member(&r, "authenticatorData")?,
            signature: b64_member(&r, "signature")?,
            user_handle,
        })
    }
}
