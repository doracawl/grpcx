//! A software authenticator plus client for tests: it reads the options
//! JSON a relying party sends and answers with the JSON a browser's
//! `PublicKeyCredential.toJSON()` would produce. ES256 keys only.
//! Not for production use.

use crate::cbor::{self, Value};
use crate::cose::CredentialPublicKey;
use crate::json::{self, Value as Json};
use crate::options::random_bytes;
use crate::{Error, b64url, sha256};
use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

/// One credential the authenticator holds.
#[derive(Debug, Clone)]
pub struct SoftCredential {
    /// The credential ID.
    pub id: Vec<u8>,
    /// The RP ID it is scoped to.
    pub rp_id: String,
    /// The user handle it was created for.
    pub user_id: Vec<u8>,
    /// The PKCS#8 private key.
    pub pkcs8: Vec<u8>,
    /// The current signature counter.
    pub sign_count: u32,
}

/// A software authenticator bound to one origin.
#[derive(Debug, Clone)]
pub struct SoftAuthenticator {
    /// The origin written into `clientDataJSON`.
    pub origin: String,
    /// Set UV in the flags.
    pub user_verified: bool,
    /// Set UP in the flags.
    pub user_present: bool,
    /// Set BE in the flags.
    pub backup_eligible: bool,
    /// Set BS in the flags.
    pub backup_state: bool,
    /// Added to a credential's counter on every use; 0 keeps it at 0.
    pub counter_step: u32,
    /// Answer registrations with `packed` self attestation instead of
    /// `none`.
    pub self_attestation: bool,
    /// The credentials created so far.
    pub credentials: Vec<SoftCredential>,
}

fn str_at<'v>(v: &'v Json, path: &[&str]) -> Result<&'v str, Error> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p).ok_or(Error::ResponseJson)?;
    }
    match cur {
        Json::Str(s) => Ok(s),
        _ => Err(Error::ResponseJson),
    }
}

fn ids(v: &Json, name: &str) -> Result<Vec<Vec<u8>>, Error> {
    match v.get(name) {
        None => Ok(Vec::new()),
        Some(Json::Array(a)) => a
            .iter()
            .map(|d| b64url::decode(str_at(d, &["id"])?))
            .collect(),
        Some(_) => Err(Error::ResponseJson),
    }
}

impl SoftAuthenticator {
    /// An authenticator for `origin` that sets UP and UV and counts by 1.
    pub fn new(origin: &str) -> Self {
        SoftAuthenticator {
            origin: origin.into(),
            user_verified: true,
            user_present: true,
            backup_eligible: false,
            backup_state: false,
            counter_step: 1,
            self_attestation: false,
            credentials: Vec::new(),
        }
    }

    fn flags(&self, attested: bool) -> u8 {
        let mut f = 0;
        for (on, bit) in [
            (self.user_present, 0x01),
            (self.user_verified, 0x04),
            (self.backup_eligible, 0x08),
            (self.backup_state, 0x10),
            (attested, 0x40),
        ] {
            if on {
                f |= bit;
            }
        }
        f
    }

    fn client_data(&self, type_: &str, challenge: &str) -> Vec<u8> {
        let mut s = String::from("{\"type\":");
        json::write_str(&mut s, type_);
        s.push_str(",\"challenge\":");
        json::write_str(&mut s, challenge);
        s.push_str(",\"origin\":");
        json::write_str(&mut s, &self.origin);
        s.push_str(",\"crossOrigin\":false}");
        s.into_bytes()
    }

    /// Answer `PublicKeyCredentialCreationOptionsJSON` with a
    /// `RegistrationResponseJSON` for a new ES256 credential.
    ///
    /// # Errors
    /// [`Error::ResponseJson`] for options it cannot read,
    /// [`Error::AlgorithmNotAllowed`] when ES256 is not offered,
    /// [`Error::CredentialExcluded`] when it holds an excluded
    /// credential, [`Error::Random`].
    pub fn register(&mut self, creation_options_json: &str) -> Result<String, Error> {
        let o = json::parse_object(creation_options_json.as_bytes()).ok_or(Error::ResponseJson)?;
        let rp_id = str_at(&o, &["rp", "id"])?.to_owned();
        let user_id = b64url::decode(str_at(&o, &["user", "id"])?)?;
        let challenge = str_at(&o, &["challenge"])?;
        let es256 = match o.get("pubKeyCredParams") {
            Some(Json::Array(a)) => a
                .iter()
                .any(|p| p.get("alg").and_then(Json::as_i64) == Some(-7)),
            _ => false,
        };
        if !es256 {
            return Err(Error::AlgorithmNotAllowed(-7));
        }
        let excluded = ids(&o, "excludeCredentials")?;
        if self
            .credentials
            .iter()
            .any(|c| c.rp_id == rp_id && excluded.contains(&c.id))
        {
            return Err(Error::CredentialExcluded);
        }
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| Error::Random)?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| Error::Random)?;
        let id = random_bytes::<32>()?.to_vec();
        let cose = CredentialPublicKey::from_sec1_p256(pair.public_key().as_ref())?.to_cose();
        let count = self.counter_step;
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256(rp_id.as_bytes()));
        auth_data.push(self.flags(true));
        auth_data.extend_from_slice(&count.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&id);
        auth_data.extend_from_slice(&cose);
        let client_data = self.client_data("webauthn.create", challenge);
        let sig = if self.self_attestation {
            let mut signed = auth_data.clone();
            signed.extend_from_slice(&sha256(&client_data));
            Some(pair.sign(&rng, &signed).map_err(|_| Error::Random)?)
        } else {
            None
        };
        let (fmt, stmt) = match &sig {
            Some(sig) => (
                "packed",
                alloc::vec![
                    (Value::Text("alg"), Value::Negative(6)),
                    (Value::Text("sig"), Value::Bytes(sig.as_ref())),
                ],
            ),
            None => ("none", Vec::new()),
        };
        let att = cbor::encode(&Value::Map(alloc::vec![
            (Value::Text("fmt"), Value::Text(fmt)),
            (Value::Text("attStmt"), Value::Map(stmt)),
            (Value::Text("authData"), Value::Bytes(&auth_data)),
        ]));
        self.credentials.push(SoftCredential {
            id: id.clone(),
            rp_id,
            user_id,
            pkcs8: pkcs8.as_ref().to_vec(),
            sign_count: count,
        });
        let id = b64url::encode(&id);
        Ok(alloc::format!(
            "{{\"id\":\"{id}\",\"rawId\":\"{id}\",\"type\":\"public-key\",\"response\":{{\"clientDataJSON\":\"{}\",\"attestationObject\":\"{}\",\"transports\":[\"internal\"]}},\"clientExtensionResults\":{{}},\"authenticatorAttachment\":\"platform\"}}",
            b64url::encode(&client_data),
            b64url::encode(&att),
        ))
    }

    /// Answer `PublicKeyCredentialRequestOptionsJSON` with an
    /// `AuthenticationResponseJSON`, using the first allowed credential
    /// it holds, or with an empty allow list the newest one for the RP.
    ///
    /// # Errors
    /// [`Error::ResponseJson`] for options it cannot read,
    /// [`Error::UnknownCredential`] when it holds no usable credential.
    pub fn authenticate(&mut self, request_options_json: &str) -> Result<String, Error> {
        let o = json::parse_object(request_options_json.as_bytes()).ok_or(Error::ResponseJson)?;
        let rp_id = str_at(&o, &["rpId"])?.to_owned();
        let challenge = str_at(&o, &["challenge"])?.to_owned();
        let allowed = ids(&o, "allowCredentials")?;
        let step = self.counter_step;
        let flags = self.flags(false);
        let client_data = self.client_data("webauthn.get", &challenge);
        let cred = self
            .credentials
            .iter_mut()
            .rev()
            .find(|c| c.rp_id == rp_id && (allowed.is_empty() || allowed.contains(&c.id)))
            .ok_or(Error::UnknownCredential)?;
        cred.sign_count = cred.sign_count.wrapping_add(step);
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&cred.sign_count.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&sha256(&client_data));
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &cred.pkcs8, &rng)
            .map_err(|_| Error::Random)?;
        let sig = pair.sign(&rng, &signed).map_err(|_| Error::Random)?;
        let id = b64url::encode(&cred.id);
        Ok(alloc::format!(
            "{{\"id\":\"{id}\",\"rawId\":\"{id}\",\"type\":\"public-key\",\"response\":{{\"clientDataJSON\":\"{}\",\"authenticatorData\":\"{}\",\"signature\":\"{}\",\"userHandle\":\"{}\"}},\"clientExtensionResults\":{{}},\"authenticatorAttachment\":\"platform\"}}",
            b64url::encode(&client_data),
            b64url::encode(&auth_data),
            b64url::encode(sig.as_ref()),
            b64url::encode(&cred.user_id),
        ))
    }
}
