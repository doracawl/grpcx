//! A stable JSON form for [`Passkey`], [`PendingRegistration`] and
//! [`PendingAuthentication`], for callers that keep them in a store.
//! Every object carries `"v"`, the format version; this is version 1.
//! Byte strings are unpadded base64url, the public key is its COSE_Key.
//!
//! ```text
//! passkey: {"v":1,"id":B64,"publicKey":B64,"signCount":N,"userVerified":BOOL,
//!           "backupEligible":BOOL,"backupState":BOOL,"userId":B64|null,
//!           "transports":[STR...]}
//! pending registration: {"v":1,"challenge":B64,"userId":B64,
//!           "userVerification":STR,"algorithms":[N...],"exclude":[B64...]}
//! pending authentication: {"v":1,"challenge":B64,"userVerification":STR,
//!           "credentials":[passkey...]}
//! ```

use crate::ceremony::{Passkey, PendingAuthentication, PendingRegistration};
use crate::cose::{CoseAlgorithm, CredentialPublicKey};
use crate::json::{self, Value, write_str};
use crate::options::UserVerification;
use crate::{Error, b64url};
use alloc::string::String;
use alloc::vec::Vec;

/// The format version written and the only one read.
pub const FORMAT_VERSION: i64 = 1;

fn open(out: &mut String) {
    out.push_str(&alloc::format!("{{\"v\":{FORMAT_VERSION}"));
}

fn key(out: &mut String, name: &str) {
    out.push(',');
    write_str(out, name);
    out.push(':');
}

fn list<T>(out: &mut String, items: &[T], mut each: impl FnMut(&mut String, &T)) {
    out.push('[');
    for (i, x) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        each(out, x);
    }
    out.push(']');
}

fn bytes(out: &mut String, b: &[u8]) {
    write_str(out, &b64url::encode(b));
}

fn passkey_into(out: &mut String, p: &Passkey) {
    open(out);
    key(out, "id");
    bytes(out, &p.id);
    key(out, "publicKey");
    bytes(out, &p.public_key.to_cose());
    key(out, "signCount");
    out.push_str(&alloc::format!("{}", p.sign_count));
    key(out, "userVerified");
    out.push_str(if p.user_verified { "true" } else { "false" });
    key(out, "backupEligible");
    out.push_str(if p.backup_eligible { "true" } else { "false" });
    key(out, "backupState");
    out.push_str(if p.backup_state { "true" } else { "false" });
    key(out, "userId");
    match &p.user_id {
        Some(u) => bytes(out, u),
        None => out.push_str("null"),
    }
    key(out, "transports");
    list(out, &p.transports, |o, t| write_str(o, t));
    out.push('}');
}

// a version-1 object, or StoredJson
fn versioned(v: &Value) -> Result<(), Error> {
    match v.get("v").and_then(Value::as_i64) {
        Some(FORMAT_VERSION) => Ok(()),
        _ => Err(Error::StoredJson),
    }
}

fn get_bytes(v: &Value, name: &str) -> Result<Vec<u8>, Error> {
    match v.get(name) {
        Some(Value::Str(s)) => b64url::decode(s).map_err(|_| Error::StoredJson),
        _ => Err(Error::StoredJson),
    }
}

fn get_bool(v: &Value, name: &str) -> Result<bool, Error> {
    match v.get(name) {
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(Error::StoredJson),
    }
}

fn get_array<'v>(v: &'v Value, name: &str) -> Result<&'v [Value], Error> {
    match v.get(name) {
        Some(Value::Array(a)) => Ok(a),
        _ => Err(Error::StoredJson),
    }
}

fn get_uv(v: &Value) -> Result<UserVerification, Error> {
    match v.get("userVerification") {
        Some(Value::Str(s)) => UserVerification::parse(s).ok_or(Error::StoredJson),
        _ => Err(Error::StoredJson),
    }
}

fn passkey_from(v: &Value) -> Result<Passkey, Error> {
    versioned(v)?;
    let sign_count = v
        .get("signCount")
        .and_then(Value::as_i64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Error::StoredJson)?;
    let user_id = match v.get("userId") {
        Some(Value::Null) => None,
        Some(_) => Some(get_bytes(v, "userId")?),
        None => return Err(Error::StoredJson),
    };
    let transports = get_array(v, "transports")?
        .iter()
        .map(|t| match t {
            Value::Str(s) => Ok(s.clone()),
            _ => Err(Error::StoredJson),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Passkey {
        id: get_bytes(v, "id")?,
        public_key: CredentialPublicKey::from_cose(&get_bytes(v, "publicKey")?)
            .map_err(|_| Error::StoredJson)?,
        sign_count,
        user_verified: get_bool(v, "userVerified")?,
        backup_eligible: get_bool(v, "backupEligible")?,
        backup_state: get_bool(v, "backupState")?,
        user_id,
        transports,
    })
}

fn parse(input: &[u8]) -> Result<Value, Error> {
    let v = json::parse_object(input).ok_or(Error::StoredJson)?;
    versioned(&v)?;
    Ok(v)
}

impl Passkey {
    /// The version-1 JSON form.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        passkey_into(&mut out, self);
        out
    }

    /// Read the JSON form.
    ///
    /// # Errors
    /// [`Error::StoredJson`].
    pub fn from_json(input: &[u8]) -> Result<Self, Error> {
        passkey_from(&parse(input)?)
    }
}

impl PendingRegistration {
    /// The version-1 JSON form.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        open(&mut out);
        key(&mut out, "challenge");
        bytes(&mut out, &self.challenge);
        key(&mut out, "userId");
        bytes(&mut out, &self.user_id);
        key(&mut out, "userVerification");
        write_str(&mut out, self.user_verification.as_str());
        key(&mut out, "algorithms");
        list(&mut out, &self.algorithms, |o, a| {
            o.push_str(&alloc::format!("{}", a.id()));
        });
        key(&mut out, "exclude");
        list(&mut out, &self.exclude, |o, id| bytes(o, id));
        out.push('}');
        out
    }

    /// Read the JSON form.
    ///
    /// # Errors
    /// [`Error::StoredJson`].
    pub fn from_json(input: &[u8]) -> Result<Self, Error> {
        let v = parse(input)?;
        let algorithms = get_array(&v, "algorithms")?
            .iter()
            .map(|a| {
                a.as_i64()
                    .and_then(CoseAlgorithm::from_id)
                    .ok_or(Error::StoredJson)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let exclude = get_array(&v, "exclude")?
            .iter()
            .map(|e| match e {
                Value::Str(s) => b64url::decode(s).map_err(|_| Error::StoredJson),
                _ => Err(Error::StoredJson),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PendingRegistration {
            challenge: get_bytes(&v, "challenge")?,
            user_id: get_bytes(&v, "userId")?,
            user_verification: get_uv(&v)?,
            algorithms,
            exclude,
        })
    }
}

impl PendingAuthentication {
    /// The version-1 JSON form.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        open(&mut out);
        key(&mut out, "challenge");
        bytes(&mut out, &self.challenge);
        key(&mut out, "userVerification");
        write_str(&mut out, self.user_verification.as_str());
        key(&mut out, "credentials");
        list(&mut out, &self.credentials, passkey_into);
        out.push('}');
        out
    }

    /// Read the JSON form.
    ///
    /// # Errors
    /// [`Error::StoredJson`].
    pub fn from_json(input: &[u8]) -> Result<Self, Error> {
        let v = parse(input)?;
        let credentials = get_array(&v, "credentials")?
            .iter()
            .map(passkey_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PendingAuthentication {
            challenge: get_bytes(&v, "challenge")?,
            user_verification: get_uv(&v)?,
            credentials,
        })
    }
}
