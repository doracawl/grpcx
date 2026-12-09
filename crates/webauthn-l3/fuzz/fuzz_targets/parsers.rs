//! Run the CBOR, JSON, authenticator data, attestation object, COSE key
//! and stored-state parsers over arbitrary bytes; decoded CBOR must
//! re-encode to something that decodes to the same value.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    webauthn_l3::__fuzz::parse_all(data);
});
