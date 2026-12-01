//! HPACK / QPACK Huffman decoding (RFC 7541 §5.2, Appendix B;
//! QPACK reuses the code, RFC 9204 §4.1.2).
//!
//! The code is canonical: codes are assigned in order of
//! (length, symbol), so the 257 code lengths below fully
//! determine every code word. Decoding walks one bit at a
//! time against per-length first codes; header strings are
//! short and decoded once per field line.

use crate::Error;
use alloc::vec::Vec;

/// Code length in bits of each symbol 0..=255 and of EOS (256).
const CODE_LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

const MIN_LEN: usize = 5;
const MAX_LEN: usize = 30;
const EOS: u16 = 256;

/// Symbols ordered by (code length, symbol), and for each
/// length its first code and the index of its first symbol.
struct Canon {
    symbols: [u16; 257],
    first_code: [u32; MAX_LEN + 1],
    first_index: [u16; MAX_LEN + 1],
    count: [u16; MAX_LEN + 1],
}

const fn canon() -> Canon {
    let mut c = Canon {
        symbols: [0; 257],
        first_code: [0; MAX_LEN + 1],
        first_index: [0; MAX_LEN + 1],
        count: [0; MAX_LEN + 1],
    };
    let mut n = 0;
    let mut code: u32 = 0;
    let mut len = MIN_LEN;
    while len <= MAX_LEN {
        c.first_code[len] = code;
        c.first_index[len] = n as u16;
        let mut s = 0;
        while s < 257 {
            if CODE_LENGTHS[s] as usize == len {
                c.symbols[n] = s as u16;
                n += 1;
                c.count[len] += 1;
                code += 1;
            }
            s += 1;
        }
        code <<= 1;
        len += 1;
    }
    c
}

static CANON: Canon = canon();

/// Decode a Huffman-coded string literal.
///
/// # Errors
/// [`Error::QpackDecode`] on an EOS symbol inside the string,
/// padding longer than 7 bits, or padding that is not the
/// most significant bits of EOS (all ones), as RFC 7541 §5.2
/// requires a decoder to treat these as errors.
pub(crate) fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let mut code: u32 = 0;
    let mut len = 0usize;
    for &byte in input {
        for shift in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> shift) & 1);
            len += 1;
            if len < MIN_LEN {
                continue;
            }
            if len > MAX_LEN {
                return Err(Error::QpackDecode);
            }
            let offset = code.wrapping_sub(CANON.first_code[len]);
            if offset < u32::from(CANON.count[len]) {
                let sym = CANON.symbols[usize::from(CANON.first_index[len]) + offset as usize];
                if sym == EOS {
                    return Err(Error::QpackDecode);
                }
                out.push(sym as u8);
                code = 0;
                len = 0;
            }
        }
    }
    if len > 7 || code != (1u32 << len) - 1 {
        return Err(Error::QpackDecode);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn dec(s: &str) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        decode(&hex(s), &mut out).map(|()| out)
    }

    #[test]
    fn rfc7541_appendix_c_vectors() {
        assert_eq!(dec("f1e3c2e5f23a6ba0ab90f4ff").unwrap(), b"www.example.com");
        assert_eq!(dec("a8eb10649cbf").unwrap(), b"no-cache");
        assert_eq!(dec("25a849e95ba97d7f").unwrap(), b"custom-key");
        assert_eq!(dec("25a849e95bb8e8b4bf").unwrap(), b"custom-value");
        assert_eq!(dec("6402").unwrap(), b"302");
        assert_eq!(dec("aec3771a4b").unwrap(), b"private");
        assert_eq!(
            dec("d07abe941054d444a8200595040b8166e082a62d1bff").unwrap(),
            b"Mon, 21 Oct 2013 20:13:21 GMT"
        );
        assert_eq!(
            dec("9d29ad171863c78f0b97c8e9ae82ae43d3").unwrap(),
            b"https://www.example.com"
        );
    }

    #[test]
    fn the_code_is_complete() {
        // Kraft sum of a complete prefix code is exactly 1
        let sum: u64 = CODE_LENGTHS
            .iter()
            .map(|&l| 1u64 << (MAX_LEN - l as usize))
            .sum();
        assert_eq!(sum, 1u64 << MAX_LEN);
        assert_eq!(
            CANON.first_code[30] + u32::from(CANON.count[30]) - 1,
            (1 << 30) - 1
        );
    }

    #[test]
    fn hostile_padding_and_eos_are_rejected() {
        assert_eq!(dec("").unwrap(), b"");
        // 8 bits of ones: padding longer than 7 bits
        assert!(dec("ff").is_err());
        // "0" is 00000; then zero padding instead of ones
        assert!(dec("00").is_err());
        // "0" then three one-bits is valid
        assert_eq!(dec("07").unwrap(), b"0");
        // a full EOS (30 ones) inside the string
        assert!(dec("fffffffc").is_err());
        assert!(dec("ffffffff").is_err());
        let _ = vec![0u8];
    }
}
