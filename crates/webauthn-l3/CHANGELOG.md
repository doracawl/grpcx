# Changelog

All notable changes to `webauthn-l3` are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Registration (§7.1) and authentication (§7.2) checks for WebAuthn
  Level 3 relying parties: `verify_registration`, `verify_assertion`,
  `assertion::verify_signed_data`, `assertion::check_identity`.
- `RelyingParty` start / finish pairs for registration and login,
  `Passkey` (with `from_parts` for keys registered elsewhere and
  `update` after a login), pending ceremony state, and a versioned JSON
  form for all three (`store`).
- Creation and request options JSON (`options`), 32-byte challenges
  from the system random source.
- Reading `PublicKeyCredential.toJSON()` output.
- COSE keys ES256, ES384, EdDSA (Ed25519) and RS256; attestation
  formats `none` and `packed` self attestation, every other format
  refused by name.
- A strict CBOR reader and encoder (`cbor`), a strict JSON reader.
- `soft-authenticator` feature: a software authenticator and fixed
  vectors for tests.
- Tests against every W3C WebAuthn Level 3 §16 example, a fuzz target.
