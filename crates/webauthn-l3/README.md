# webauthn-l3

Server-side (relying party) verification for
[Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/):
registration (§7.1) and authentication (§7.2) checks, the options JSON
a relying party sends to the browser, and a stable JSON form for the
state it keeps. Signatures and SHA-256 come from `ring`; CBOR, JSON and
COSE parsing are written here.

## What it verifies

- `clientDataJSON`: `type`, `challenge`, `origin`, `crossOrigin` and
  `topOrigin`.
- Authenticator data: `rpIdHash`, the UP / UV / BE / BS / AT / ED
  flags, the signature counter, attested credential data and extension
  outputs, with no bytes left over.
- Credential public keys: ES256, ES384, EdDSA (Ed25519) and RS256.
- Attestation formats `none` and `packed` self attestation. Other
  formats, and `packed` with a certificate chain, are refused with
  `Error::UnsupportedAttestation`, never treated as `none`.
- Assertion signatures over `authenticatorData || SHA-256(clientDataJSON)`.
  A signature counter that did not increase is reported to the caller
  (`SignCount::NotIncreased`), not decided here.

## Usage

```rust,no_run
use webauthn_l3::{Passkey, PendingAuthentication, PendingRegistration, RelyingParty};

# fn demo(browser_json: &[u8]) -> Result<(), webauthn_l3::Error> {
let rp = RelyingParty::new("example.com", "Example", "https://example.com");

// registration
let (options_json, pending) = rp.start_registration(b"user-1", "alice", "Alice", &[])?;
let stored = pending.to_json(); // keep until the browser answers
let pending = PendingRegistration::from_json(stored.as_bytes())?;
let passkey: Passkey = rp.finish_registration(browser_json, &pending)?;

// login
let (options_json, pending) = rp.start_authentication(&[passkey.clone()])?;
let pending = PendingAuthentication::from_json(pending.to_json().as_bytes())?;
let result = rp.finish_authentication(browser_json, &pending)?;
if result.counter_regressed() {
    // the authenticator may be cloned: the caller decides
}
let mut passkey = passkey;
if passkey.update(&result) {
    let _ = passkey.to_json(); // store again
}
# let _ = options_json;
# Ok(())
# }
```

Lower-level entry points (`verify_registration`, `verify_assertion`,
`assertion::verify_signed_data`) take the expectations as plain
structs and the response as bytes.

The `soft-authenticator` feature adds a software authenticator
(`soft::SoftAuthenticator`) and fixed vectors (`vectors`) for tests.

## License

Apache-2.0 OR MIT.
