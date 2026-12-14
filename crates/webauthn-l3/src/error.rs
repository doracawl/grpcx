use crate::cbor::CborError;
use alloc::string::String;
use core::fmt;

/// Which check a ceremony failed. Each variant names one rule of
/// WebAuthn Level 3 §7.1 (registration) or §7.2 (authentication), or
/// one way an input is malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A challenge shorter than 16 bytes was supplied.
    ChallengeTooShort,
    /// A user handle is empty or longer than 64 bytes.
    UserId,
    /// The system random source failed.
    Random,
    /// A base64url field does not decode.
    Base64,
    /// A credential's `toJSON()` form is malformed or misses a member.
    ResponseJson,
    /// Stored state (a passkey or a pending ceremony) is malformed or
    /// has an unknown format version.
    StoredJson,
    /// The new credential is in the registration's exclude list.
    CredentialExcluded,
    /// An authentication named no credential, or one the pending state
    /// does not hold.
    UnknownCredential,
    /// `clientDataJSON` is not a JSON object with string `type`,
    /// `challenge` and `origin`, or `crossOrigin` / `topOrigin` have the
    /// wrong JSON type.
    ClientDataJson,
    /// `clientDataJSON.type` is not `webauthn.create` / `webauthn.get`.
    ClientDataType,
    /// `clientDataJSON.challenge` is not the expected challenge.
    Challenge,
    /// `clientDataJSON.origin` is not one of the expected origins.
    Origin,
    /// `crossOrigin` is true or `topOrigin` is present, and the
    /// relying party does not accept that `topOrigin` (or it is
    /// missing, or present without `crossOrigin: true`).
    TopOrigin,
    /// CBOR in `attestationObject` or `authenticatorData` is malformed.
    Cbor(CborError),
    /// `attestationObject` lacks `fmt`, `attStmt` or `authData`, or one
    /// of them has the wrong type.
    AttestationObject,
    /// `authenticatorData` is too short, its length disagrees with its
    /// AT / ED flags, or the extensions are not a CBOR map.
    AuthenticatorData,
    /// Attested credential data is missing from a registration.
    MissingAttestedCredentialData,
    /// Attested credential data is present in an assertion.
    UnexpectedAttestedCredentialData,
    /// `credentialId` is longer than 1023 bytes.
    CredentialIdTooLong,
    /// The credential ID the client reports (`rawId`) differs from the
    /// one in the authenticator data, or from the stored credential's.
    CredentialIdMismatch,
    /// The credential ID is not in the request's `allowCredentials`.
    CredentialNotAllowed,
    /// `rpIdHash` is not SHA-256 of the RP ID.
    RpIdHash,
    /// The user-present (UP) flag is clear.
    UserPresent,
    /// User verification was required and the UV flag is clear.
    UserVerified,
    /// BS (backup state) is set while BE (backup eligible) is clear.
    BackupState,
    /// BE differs from the value recorded when the credential was
    /// registered.
    BackupEligibility,
    /// The COSE public key is malformed.
    CoseKey,
    /// The COSE key's type, algorithm and curve do not belong together.
    CoseKeyMismatch,
    /// The COSE algorithm is valid but not implemented (for example
    /// ES512 or Ed448).
    UnsupportedAlgorithm(i64),
    /// The credential's algorithm is not one the relying party offered.
    AlgorithmNotAllowed(i64),
    /// The attestation format is not implemented: anything other than
    /// `none` and self attestation in `packed`, including `packed` with
    /// a certificate chain. Carries the format name.
    UnsupportedAttestation(String),
    /// `attStmt` does not have the shape its format defines.
    AttestationStatement,
    /// A `packed` self attestation's `alg` differs from the credential
    /// key's algorithm.
    AttestationAlgorithmMismatch,
    /// A signature does not verify.
    Signature,
    /// The assertion's `userHandle` differs from the credential's user,
    /// or is missing when no credential list was sent.
    UserHandle,
}

impl From<CborError> for Error {
    fn from(e: CborError) -> Self {
        Error::Cbor(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::ChallengeTooShort => f.write_str("challenge shorter than 16 bytes"),
            Error::UserId => f.write_str("user handle empty or longer than 64 bytes"),
            Error::Random => f.write_str("system random source failed"),
            Error::Base64 => f.write_str("invalid base64url"),
            Error::ResponseJson => f.write_str("malformed credential JSON"),
            Error::StoredJson => f.write_str("malformed or unknown-version stored state"),
            Error::CredentialExcluded => f.write_str("credential is in the exclude list"),
            Error::UnknownCredential => {
                f.write_str("credential not offered for this authentication")
            }
            Error::ClientDataJson => f.write_str("malformed clientDataJSON"),
            Error::ClientDataType => f.write_str("clientDataJSON.type mismatch"),
            Error::Challenge => f.write_str("challenge mismatch"),
            Error::Origin => f.write_str("origin not accepted"),
            Error::TopOrigin => f.write_str("cross-origin call or topOrigin not accepted"),
            Error::Cbor(e) => write!(f, "{e}"),
            Error::AttestationObject => f.write_str("malformed attestationObject"),
            Error::AuthenticatorData => f.write_str("malformed authenticatorData"),
            Error::MissingAttestedCredentialData => {
                f.write_str("registration lacks attested credential data")
            }
            Error::UnexpectedAttestedCredentialData => {
                f.write_str("assertion carries attested credential data")
            }
            Error::CredentialIdTooLong => f.write_str("credential ID longer than 1023 bytes"),
            Error::CredentialIdMismatch => f.write_str("credential ID mismatch"),
            Error::CredentialNotAllowed => f.write_str("credential not in allowCredentials"),
            Error::RpIdHash => f.write_str("rpIdHash mismatch"),
            Error::UserPresent => f.write_str("user presence flag clear"),
            Error::UserVerified => f.write_str("user verification required but flag clear"),
            Error::BackupState => f.write_str("backup state set without backup eligibility"),
            Error::BackupEligibility => f.write_str("backup eligibility changed"),
            Error::CoseKey => f.write_str("malformed COSE key"),
            Error::CoseKeyMismatch => f.write_str("COSE key type, algorithm and curve disagree"),
            Error::UnsupportedAlgorithm(a) => write!(f, "unsupported COSE algorithm {a}"),
            Error::AlgorithmNotAllowed(a) => write!(f, "COSE algorithm {a} not allowed"),
            Error::UnsupportedAttestation(fmt) => {
                write!(f, "unsupported attestation format {fmt:?}")
            }
            Error::AttestationStatement => f.write_str("malformed attestation statement"),
            Error::AttestationAlgorithmMismatch => {
                f.write_str("attestation algorithm differs from the credential's")
            }
            Error::Signature => f.write_str("signature does not verify"),
            Error::UserHandle => f.write_str("user handle mismatch"),
        }
    }
}

impl core::error::Error for Error {}
