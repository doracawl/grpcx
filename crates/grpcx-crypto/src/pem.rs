//! RFC 7468 PEM: certificate chains and private keys as written by
//! ACME clients and OpenSSL.

use alloc::vec::Vec;

/// Encoding of a private key found in a PEM file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEncoding {
    /// `PRIVATE KEY` — PKCS#8.
    Pkcs8,
    /// `EC PRIVATE KEY` — SEC1.
    Sec1,
    /// `RSA PRIVATE KEY` — PKCS#1.
    Pkcs1,
}

/// Why a PEM file could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PemError {
    /// Not UTF-8, a `BEGIN` without its `END`, or a body that is
    /// not base64.
    Malformed,
    /// No `CERTIFICATE` block.
    NoCertificate,
    /// No private key block.
    NoPrivateKey,
}

/// One decoded block.
struct Block<'a> {
    label: &'a str,
    der: Vec<u8>,
}

fn blocks(pem: &[u8]) -> Result<Vec<Block<'_>>, PemError> {
    let text = core::str::from_utf8(pem).map_err(|_| PemError::Malformed)?;
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let mut body = alloc::string::String::new();
        let mut closed = false;
        for l in lines.by_ref() {
            let l = l.trim();
            if l.starts_with("-----END ") {
                if l.strip_prefix("-----END ")
                    .and_then(|e| e.strip_suffix("-----"))
                    != Some(label)
                {
                    return Err(PemError::Malformed);
                }
                closed = true;
                break;
            }
            body.push_str(l);
        }
        if !closed {
            return Err(PemError::Malformed);
        }
        let der = base64_rfc4648::decode(&body).map_err(|_| PemError::Malformed)?;
        out.push(Block { label, der });
    }
    Ok(out)
}

/// Every `CERTIFICATE` block in file order (leaf first in a
/// fullchain file).
///
/// # Errors
/// [`PemError::Malformed`] or [`PemError::NoCertificate`].
pub fn certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>, PemError> {
    let certs: Vec<Vec<u8>> = blocks(pem)?
        .into_iter()
        .filter(|b| b.label == "CERTIFICATE")
        .map(|b| b.der)
        .collect();
    if certs.is_empty() {
        return Err(PemError::NoCertificate);
    }
    Ok(certs)
}

/// The first private-key block.
///
/// # Errors
/// [`PemError::Malformed`] or [`PemError::NoPrivateKey`].
pub fn private_key(pem: &[u8]) -> Result<(KeyEncoding, Vec<u8>), PemError> {
    for b in blocks(pem)? {
        let enc = match b.label {
            "PRIVATE KEY" => KeyEncoding::Pkcs8,
            "EC PRIVATE KEY" => KeyEncoding::Sec1,
            "RSA PRIVATE KEY" => KeyEncoding::Pkcs1,
            _ => continue,
        };
        return Ok((enc, b.der));
    }
    Err(PemError::NoPrivateKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO: &[u8] =
        b"junk before\n-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n\
        -----BEGIN CERTIFICATE-----\r\nAw==\r\n-----END CERTIFICATE-----\n";

    #[test]
    fn reads_every_certificate_in_order() {
        assert_eq!(
            certificates(TWO),
            Ok(alloc::vec![alloc::vec![0, 1, 2], alloc::vec![3]])
        );
    }

    #[test]
    fn maps_key_labels_and_skips_other_blocks() {
        let pem = b"-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n\
            -----BEGIN EC PRIVATE KEY-----\nAAE=\n-----END EC PRIVATE KEY-----\n";
        assert_eq!(private_key(pem), Ok((KeyEncoding::Sec1, alloc::vec![0, 1])));
        assert_eq!(private_key(TWO), Err(PemError::NoPrivateKey));
    }

    #[test]
    fn rejects_unterminated_mismatched_and_bad_base64() {
        assert_eq!(
            certificates(b"-----BEGIN CERTIFICATE-----\nAAEC\n"),
            Err(PemError::Malformed)
        );
        assert_eq!(
            certificates(b"-----BEGIN CERTIFICATE-----\nAAEC\n-----END PRIVATE KEY-----\n"),
            Err(PemError::Malformed)
        );
        assert_eq!(
            certificates(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"),
            Err(PemError::Malformed)
        );
        assert_eq!(certificates(b"nothing"), Err(PemError::NoCertificate));
    }
}
