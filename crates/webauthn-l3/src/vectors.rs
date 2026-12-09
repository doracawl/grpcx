//! Fixed vectors for tests of code built on this crate: the W3C
//! WebAuthn Level 3 example "ES256 Credential with No Attestation"
//! (§16.2, <https://www.w3.org/TR/webauthn-3/#sctn-test-vectors-none-es256>,
//! W3C Software and Document License) in the JSON forms
//! [`crate::RelyingParty`] reads and writes. The user handle is
//! `user-1`, added here; the vector's authenticator returns none.
//!
//! The authenticator data sets UP, BE and BS but not UV, so the pending
//! states ask for `userVerification: "preferred"`.

/// The RP ID.
pub const RP_ID: &str = "example.org";
/// The origin.
pub const ORIGIN: &str = "https://example.org";
/// The credential ID, base64url.
pub const CREDENTIAL_ID: &str = "-R85HbTJsv3g6nAYnLo_tj9Xm6YSKzOtlP8-wzAIS-Q";
/// [`crate::PendingRegistration`] JSON for the registration.
pub const PENDING_REGISTRATION: &str = r#"{"v":1,"challenge":"AMMPt4UxxGTStncdq417YDwBFi8vpIa-pw8oOuVW4TA","userId":"dXNlci0x","userVerification":"preferred","algorithms":[-7],"exclude":[]}"#;
/// The browser's `RegistrationResponseJSON`.
pub const REGISTRATION_RESPONSE: &str = r#"{"id":"-R85HbTJsv3g6nAYnLo_tj9Xm6YSKzOtlP8-wzAIS-Q","rawId":"-R85HbTJsv3g6nAYnLo_tj9Xm6YSKzOtlP8-wzAIS-Q","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiQU1NUHQ0VXh4R1RTdG5jZHE0MTdZRHdCRmk4dnBJYS1wdzhvT3VWVzRUQSIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5vcmciLCJjcm9zc09yaWdpbiI6ZmFsc2UsImV4dHJhRGF0YSI6ImNsaWVudERhdGFKU09OIG1heSBiZSBleHRlbmRlZCB3aXRoIGFkZGl0aW9uYWwgZmllbGRzIGluIHRoZSBmdXR1cmUsIHN1Y2ggYXMgdGhpczogQmtRZURqZGNUQnJYQmlBd0pUTEU1USJ9","attestationObject":"o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVikv6vDdDKViwYzYNOtZGHJxHNa5_jt1GWSpeDwFFKy5LVZAAAAAIRGzLmrHbN0dQsjZ_9vOh8AIPkfOR20ybL94OpwGJy6P7Y_V5umEiszrZT_PsMwCEvkpQECAyYgASFYIK_voW-XypstI-uGzLZAmNINuQhWBi6yScM6m2cvJt9hIlggkwpWuHovymYzSwNFir-HlxfBLMaO1zKQry4mZHlrkiA","transports":[]},"clientExtensionResults":{}}"#;
/// The [`crate::Passkey`] JSON that registration yields once given
/// user handle `user-1`.
pub const PASSKEY: &str = r#"{"v":1,"id":"-R85HbTJsv3g6nAYnLo_tj9Xm6YSKzOtlP8-wzAIS-Q","publicKey":"pQECAyYgASFYIK_voW-XypstI-uGzLZAmNINuQhWBi6yScM6m2cvJt9hIlggkwpWuHovymYzSwNFir-HlxfBLMaO1zKQry4mZHlrkiA","signCount":0,"userVerified":false,"backupEligible":true,"backupState":true,"userId":"dXNlci0x","transports":[]}"#;
/// [`crate::PendingAuthentication`] JSON for the login.
pub const PENDING_AUTHENTICATION: &str = r#"{"v":1,"challenge":"OcDnUhQXulTUPo3JUXT0I97pvzzYBP9tZchXyav01Ag","userVerification":"preferred","credentials":[{"v":1,"id":"-R85HbTJsv3g6nAYnLo_tj9Xm6YSKzOtlP8-wzAIS-Q","publicKey":"pQECAyYgASFYIK_voW-XypstI-uGzLZAmNINuQhWBi6yScM6m2cvJt9hIlggkwpWuHovymYzSwNFir-HlxfBLMaO1zKQry4mZHlrkiA","signCount":0,"userVerified":false,"backupEligible":true,"backupState":true,"userId":"dXNlci0x","transports":[]}]}"#;
/// The browser's `AuthenticationResponseJSON`.
pub const AUTHENTICATION_RESPONSE: &str = r#"{"id":"-R85HbTJsv3g6nAYnLo_tj9Xm6YSKzOtlP8-wzAIS-Q","rawId":"-R85HbTJsv3g6nAYnLo_tj9Xm6YSKzOtlP8-wzAIS-Q","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiT2NEblVoUVh1bFRVUG8zSlVYVDBJOTdwdnp6WUJQOXRaY2hYeWF2MDFBZyIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5vcmciLCJjcm9zc09yaWdpbiI6ZmFsc2V9","authenticatorData":"v6vDdDKViwYzYNOtZGHJxHNa5_jt1GWSpeDwFFKy5LUZAAAAAA","signature":"MEYCIQD1Ck4uRAkknEqFO6NhKC8JhB303UVHoTqHeAIY3v_NOAIhAISArA8Lk1OBdPV1vxGh3V14xuSGAT-TcpXqE2U-Mx6H","userHandle":null},"clientExtensionResults":{}}"#;
