//! A strict CBOR (RFC 8949) reader for the subset WebAuthn uses:
//! unsigned and negative integers, byte and text strings, arrays,
//! maps, `false`, `true` and `null`, all with definite lengths.
//!
//! Refused: indefinite lengths, tags, floats, other simple values,
//! reserved additional-information values, text that is not UTF-8,
//! duplicate map keys, nesting deeper than [`MAX_DEPTH`] and maps or
//! arrays longer than [`MAX_ENTRIES`]. Nothing is allocated for a
//! length the input cannot hold.

use alloc::vec::Vec;
use core::fmt;

/// Deepest nesting accepted; the top-level item is depth 1.
pub const MAX_DEPTH: usize = 16;
/// Most entries accepted in one array or map.
pub const MAX_ENTRIES: usize = 512;

/// One decoded item, borrowing strings from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value<'a> {
    /// Major type 0.
    Unsigned(u64),
    /// Major type 1: the value is `-1 - n`.
    Negative(u64),
    /// Major type 2.
    Bytes(&'a [u8]),
    /// Major type 3.
    Text(&'a str),
    /// Major type 4.
    Array(Vec<Value<'a>>),
    /// Major type 5, entries in input order.
    Map(Vec<(Value<'a>, Value<'a>)>),
    /// Simple values 20 and 21.
    Bool(bool),
    /// Simple value 22.
    Null,
}

impl<'a> Value<'a> {
    /// The integer value of a major type 0 or 1 item, when it fits.
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Value::Unsigned(n) => i64::try_from(n).ok(),
            Value::Negative(n) => i64::try_from(n).ok().map(|n| -1 - n),
            _ => None,
        }
    }

    /// The entries of a map.
    pub fn as_map(&self) -> Option<&[(Value<'a>, Value<'a>)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    /// The contents of a byte string.
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match *self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The contents of a text string.
    pub fn as_text(&self) -> Option<&'a str> {
        match *self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    /// In a map, the value under the integer key `key`.
    pub fn get_int(&self, key: i64) -> Option<&Value<'a>> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k.as_i64() == Some(key))
            .map(|(_, v)| v)
    }

    /// In a map, the value under the text key `key`.
    pub fn get_text(&self, key: &str) -> Option<&Value<'a>> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v)
    }
}

/// Why an input is not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CborError {
    /// The input ends inside an item.
    Truncated,
    /// Bytes follow the item.
    TrailingBytes,
    /// Indefinite length, a tag, a float, an unassigned simple value or
    /// a reserved additional-information value.
    Unsupported,
    /// A text string is not UTF-8.
    InvalidUtf8,
    /// A map has the same key twice.
    DuplicateKey,
    /// Nesting deeper than [`MAX_DEPTH`] or a container longer than
    /// [`MAX_ENTRIES`].
    LimitExceeded,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CborError::Truncated => "CBOR input ends inside an item",
            CborError::TrailingBytes => "bytes follow the CBOR item",
            CborError::Unsupported => "unsupported CBOR construct",
            CborError::InvalidUtf8 => "CBOR text string is not UTF-8",
            CborError::DuplicateKey => "CBOR map has a duplicate key",
            CborError::LimitExceeded => "CBOR nesting or length limit exceeded",
        })
    }
}

/// Decode exactly one item spanning all of `input`.
///
/// # Errors
/// [`CborError`] for malformed or refused input, including
/// [`CborError::TrailingBytes`] when anything follows the item.
pub fn decode(input: &[u8]) -> Result<Value<'_>, CborError> {
    let (v, used) = decode_prefix(input)?;
    if used != input.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(v)
}

/// Decode one item at the start of `input`; returns it and the number
/// of bytes it took.
///
/// # Errors
/// [`CborError`] for malformed or refused input.
pub fn decode_prefix(input: &[u8]) -> Result<(Value<'_>, usize), CborError> {
    let mut r = Reader { s: input, i: 0 };
    let v = r.item(1)?;
    Ok((v, r.i))
}

struct Reader<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        let end = self.i.checked_add(n).ok_or(CborError::Truncated)?;
        let out = self.s.get(self.i..end).ok_or(CborError::Truncated)?;
        self.i = end;
        Ok(out)
    }

    fn argument(&mut self, info: u8) -> Result<u64, CborError> {
        Ok(match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.take(1)?[0]),
            25 => {
                let b = self.take(2)?;
                u64::from(u16::from_be_bytes([b[0], b[1]]))
            }
            26 => {
                let b = self.take(4)?;
                u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            }
            27 => {
                let b = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                u64::from_be_bytes(a)
            }
            _ => return Err(CborError::Unsupported),
        })
    }

    // a length that must fit in what is left; each counted element
    // takes at least `min_each` bytes
    fn length(&mut self, info: u8, min_each: usize) -> Result<usize, CborError> {
        let n = self.argument(info)?;
        let left = self.s.len() - self.i;
        let n = usize::try_from(n).map_err(|_| CborError::Truncated)?;
        if n.checked_mul(min_each).is_none_or(|need| need > left) {
            return Err(CborError::Truncated);
        }
        Ok(n)
    }

    fn item(&mut self, depth: usize) -> Result<Value<'a>, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::LimitExceeded);
        }
        let head = self.take(1)?[0];
        let (major, info) = (head >> 5, head & 0x1f);
        match major {
            0 => Ok(Value::Unsigned(self.argument(info)?)),
            1 => Ok(Value::Negative(self.argument(info)?)),
            2 => {
                let n = self.length(info, 1)?;
                Ok(Value::Bytes(self.take(n)?))
            }
            3 => {
                let n = self.length(info, 1)?;
                let raw = self.take(n)?;
                let text = core::str::from_utf8(raw).map_err(|_| CborError::InvalidUtf8)?;
                Ok(Value::Text(text))
            }
            4 => {
                let n = self.length(info, 1)?;
                if n > MAX_ENTRIES {
                    return Err(CborError::LimitExceeded);
                }
                let mut out = Vec::with_capacity(n);
                for _ in 0..n {
                    out.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(out))
            }
            5 => {
                let n = self.length(info, 2)?;
                if n > MAX_ENTRIES {
                    return Err(CborError::LimitExceeded);
                }
                let mut out: Vec<(Value<'a>, Value<'a>)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let k = self.item(depth + 1)?;
                    if out.iter().any(|(seen, _)| *seen == k) {
                        return Err(CborError::DuplicateKey);
                    }
                    let v = self.item(depth + 1)?;
                    out.push((k, v));
                }
                Ok(Value::Map(out))
            }
            7 => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                _ => Err(CborError::Unsupported),
            },
            // major type 6: tags
            _ => Err(CborError::Unsupported),
        }
    }
}

/// Encode `v` with the shortest argument forms (RFC 8949 §4.2.1
/// preferred serialization); map entries keep their order.
pub fn encode(v: &Value<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out, v);
    out
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if let Ok(b) = u8::try_from(n) {
        out.extend_from_slice(&[m | 24, b]);
    } else if let Ok(h) = u16::try_from(n) {
        out.push(m | 25);
        out.extend_from_slice(&h.to_be_bytes());
    } else if let Ok(w) = u32::try_from(n) {
        out.push(m | 26);
        out.extend_from_slice(&w.to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn write(out: &mut Vec<u8>, v: &Value<'_>) {
    match v {
        Value::Unsigned(n) => head(out, 0, *n),
        Value::Negative(n) => head(out, 1, *n),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            head(out, 3, t.len() as u64);
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(a) => {
            head(out, 4, a.len() as u64);
            a.iter().for_each(|x| write(out, x));
        }
        Value::Map(m) => {
            head(out, 5, m.len() as u64);
            for (k, x) in m {
                write(out, k);
                write(out, x);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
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

    #[test]
    fn rfc8949_appendix_a_examples() {
        let cases: &[(&str, Value<'_>)] = &[
            ("00", Value::Unsigned(0)),
            ("17", Value::Unsigned(23)),
            ("1818", Value::Unsigned(24)),
            ("1903e8", Value::Unsigned(1000)),
            ("1a000f4240", Value::Unsigned(1_000_000)),
            ("1bffffffffffffffff", Value::Unsigned(u64::MAX)),
            ("20", Value::Negative(0)),
            ("3863", Value::Negative(99)),
            ("40", Value::Bytes(&[])),
            ("4401020304", Value::Bytes(&[1, 2, 3, 4])),
            ("6449455446", Value::Text("IETF")),
            ("62c3bc", Value::Text("\u{fc}")),
            ("f4", Value::Bool(false)),
            ("f5", Value::Bool(true)),
            ("f6", Value::Null),
            (
                "83010203",
                Value::Array(vec![
                    Value::Unsigned(1),
                    Value::Unsigned(2),
                    Value::Unsigned(3),
                ]),
            ),
            (
                "a201020304",
                Value::Map(vec![
                    (Value::Unsigned(1), Value::Unsigned(2)),
                    (Value::Unsigned(3), Value::Unsigned(4)),
                ]),
            ),
        ];
        for (h, want) in cases {
            let bytes = hex(h);
            assert_eq!(decode(&bytes).as_ref(), Ok(want), "{h}");
            assert_eq!(encode(want), bytes, "{h}");
        }
        assert_eq!(Value::Negative(99).as_i64(), Some(-100));
        assert_eq!(Value::Negative(u64::MAX).as_i64(), None);
    }

    #[test]
    fn refuses_what_webauthn_never_sends() {
        let cases: &[(&str, CborError)] = &[
            ("", CborError::Truncated),
            ("18", CborError::Truncated),
            ("1900", CborError::Truncated),
            ("43010203ff", CborError::TrailingBytes),
            ("4401", CborError::Truncated),
            ("5f4101ff", CborError::Unsupported),
            ("9f01ff", CborError::Unsupported),
            ("bf6161f5ff", CborError::Unsupported),
            ("c11a514b67b0", CborError::Unsupported),
            ("f97c00", CborError::Unsupported),
            ("fb3ff199999999999a", CborError::Unsupported),
            ("f7", CborError::Unsupported),
            ("f0", CborError::Unsupported),
            ("1c", CborError::Unsupported),
            ("62c328", CborError::InvalidUtf8),
            ("a201020103", CborError::DuplicateKey),
            ("a2616101616102", CborError::DuplicateKey),
            ("a1", CborError::Truncated),
            ("a1010203", CborError::TrailingBytes),
            ("5bffffffffffffffff", CborError::Truncated),
            ("9bffffffffffffffff", CborError::Truncated),
            ("bbffffffffffffffff", CborError::Truncated),
        ];
        for (h, want) in cases {
            assert_eq!(decode(&hex(h)), Err(*want), "{h}");
        }
    }

    #[test]
    fn nesting_and_length_limits() {
        let mut ok = vec![0x81; MAX_DEPTH - 1];
        ok.push(0x00);
        assert!(decode(&ok).is_ok());
        let mut deep = vec![0x81; MAX_DEPTH];
        deep.push(0x00);
        assert_eq!(decode(&deep), Err(CborError::LimitExceeded));
        let mut long = vec![0x99, 0x02, 0x01];
        long.extend(core::iter::repeat_n(0u8, MAX_ENTRIES + 1));
        assert_eq!(decode(&long), Err(CborError::LimitExceeded));
    }

    #[test]
    fn prefix_reports_consumed_length() {
        assert_eq!(
            decode_prefix(&[0x41, 0x07, 0xff, 0xff]),
            Ok((Value::Bytes(&[7]), 2))
        );
    }
}
