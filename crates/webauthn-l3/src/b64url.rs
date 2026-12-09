//! Unpadded base64url (RFC 4648 §5), the encoding WebAuthn uses for
//! binary values in JSON.

use crate::Error;
use alloc::string::String;
use alloc::vec::Vec;
use base64_rfc4648::{Alphabet, PaddingMode, decode_padded, encode_with};

/// Encode without `=` padding.
pub fn encode(bytes: &[u8]) -> String {
    let mut s = encode_with(bytes, Alphabet::UrlSafe);
    while s.ends_with('=') {
        s.pop();
    }
    s
}

/// Decode unpadded base64url. Padding, the standard alphabet's `+` and
/// `/`, and non-zero trailing bits are refused.
///
/// # Errors
/// [`Error::Base64`].
pub fn decode(s: &str) -> Result<Vec<u8>, Error> {
    if s.contains('=') {
        return Err(Error::Base64);
    }
    decode_padded(s, Alphabet::UrlSafe, PaddingMode::Tolerant).map_err(|_| Error::Base64)
}
