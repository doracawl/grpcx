//! A strict JSON (RFC 8259) reader and a small writer, enough for
//! `clientDataJSON`, the `toJSON()` form of a credential and the
//! options a relying party sends. Numbers are kept as their literal
//! text.

use alloc::string::String;
use alloc::vec::Vec;

const MAX_DEPTH: usize = 16;
// bounds the quadratic duplicate-name check
const MAX_ENTRIES: usize = 512;

/// One JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Str(String),
    Bool(bool),
    Null,
    /// The literal as written.
    Number(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    /// An integer literal without fraction or exponent, in range.
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Number(n) if !n.contains(['.', 'e', 'E']) => n.parse().ok(),
            _ => None,
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Object(m) => m.iter().find(|(k, _)| k == name).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Parse a top-level object into its members in order. Duplicate
/// member names, at any level, are refused so two readers cannot see
/// different values for one name.
pub(crate) fn parse_object(input: &[u8]) -> Option<Value> {
    let mut p = Parser { s: input, i: 0 };
    p.ws();
    let members = p.object(0)?;
    p.ws();
    if p.i != p.s.len() {
        return None;
    }
    Some(Value::Object(members))
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }
    fn eat(&mut self, c: u8) -> Option<()> {
        (self.bump()? == c).then_some(())
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn object(&mut self, depth: usize) -> Option<Vec<(String, Value)>> {
        if depth >= MAX_DEPTH {
            return None;
        }
        self.eat(b'{')?;
        let mut out = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Some(out);
        }
        loop {
            self.ws();
            let key = self.string()?;
            self.ws();
            self.eat(b':')?;
            self.ws();
            let v = self.value(depth + 1)?;
            out.push((key, v));
            if out.len() > MAX_ENTRIES {
                return None;
            }
            self.ws();
            match self.bump()? {
                b',' => continue,
                b'}' => break,
                _ => return None,
            }
        }
        for (n, (k, _)) in out.iter().enumerate() {
            if out[..n].iter().any(|(j, _)| j == k) {
                return None;
            }
        }
        Some(out)
    }

    fn array(&mut self, depth: usize) -> Option<Vec<Value>> {
        if depth >= MAX_DEPTH {
            return None;
        }
        self.eat(b'[')?;
        let mut out = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Some(out);
        }
        loop {
            self.ws();
            out.push(self.value(depth + 1)?);
            if out.len() > MAX_ENTRIES {
                return None;
            }
            self.ws();
            match self.bump()? {
                b',' => continue,
                b']' => return Some(out),
                _ => return None,
            }
        }
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        match self.peek()? {
            b'"' => self.string().map(Value::Str),
            b'{' => self.object(depth).map(Value::Object),
            b'[' => self.array(depth).map(Value::Array),
            b't' => self.literal(b"true").map(|_| Value::Bool(true)),
            b'f' => self.literal(b"false").map(|_| Value::Bool(false)),
            b'n' => self.literal(b"null").map(|_| Value::Null),
            _ => self.number().map(Value::Number),
        }
    }

    fn literal(&mut self, word: &[u8]) -> Option<()> {
        let end = self.i.checked_add(word.len())?;
        (self.s.get(self.i..end)? == word).then(|| self.i = end)
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    fn number(&mut self) -> Option<String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek()? {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            (self.digits() > 0).then_some(())?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            (self.digits() > 0).then_some(())?;
        }
        // only ASCII digits, signs, '.' and 'e' were consumed
        String::from_utf8(self.s[start..self.i].to_vec()).ok()
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..4 {
            v = v * 16 + char::from(self.bump()?).to_digit(16)?;
        }
        Some(v)
    }

    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            match self.bump()? {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let c = match self.bump()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.escaped_char()?,
                        _ => return None,
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                c if c < 0x20 => return None,
                c => out.push(c),
            }
        }
    }

    fn escaped_char(&mut self) -> Option<char> {
        let hi = self.hex4()?;
        if (0xD800..0xDC00).contains(&hi) {
            self.eat(b'\\')?;
            self.eat(b'u')?;
            let lo = self.hex4()?;
            if !(0xDC00..0xE000).contains(&lo) {
                return None;
            }
            return char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00));
        }
        char::from_u32(hi)
    }
}

/// Append `s` to `out` as a JSON string.
pub(crate) fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                out.push_str(&alloc::format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nested_values() {
        let v = parse_object(
            br#" {"type":"webauthn.get","n":-1.5e3,"o":{"a":[1,null,true]},"c":false,"e":"\u00e9\ud83d\ude00\n"} "#,
        )
        .unwrap();
        assert_eq!(v.get("type"), Some(&Value::Str("webauthn.get".into())));
        assert_eq!(v.get("n"), Some(&Value::Number("-1.5e3".into())));
        assert_eq!(v.get("n").and_then(Value::as_i64), None);
        assert_eq!(
            v.get("o").and_then(|o| o.get("a")),
            Some(&Value::Array(alloc::vec![
                Value::Number("1".into()),
                Value::Null,
                Value::Bool(true)
            ]))
        );
        assert_eq!(v.get("c"), Some(&Value::Bool(false)));
        assert_eq!(v.get("e"), Some(&Value::Str("\u{e9}\u{1F600}\n".into())));
    }

    #[test]
    fn refuses_bad_syntax_and_duplicates() {
        for bad in [
            &br#"{"a":1,"a":2}"#[..],
            br#"{"o":{"a":1,"a":2}}"#,
            br#"{"a":01}"#,
            br#"{"a":"x"} x"#,
            br#"{"a":"\ud800"}"#,
            b"{\"a\":\"\x01\"}",
            br#"[1]"#,
            br#"{"a":1,}"#,
            br#"{"a":[1,]}"#,
            br#"{"a":tru}"#,
            br#"{"a":-}"#,
            br#"{"a":1.}"#,
            b"{\"a\":\"\xff\"}",
        ] {
            assert!(
                parse_object(bad).is_none(),
                "{:?}",
                core::str::from_utf8(bad)
            );
        }
        let deep = alloc::format!("{}1{}", "{\"a\":".repeat(20), "}".repeat(20));
        assert!(parse_object(deep.as_bytes()).is_none());
        let long = alloc::format!("{{\"a\":[{}0]}}", "0,".repeat(MAX_ENTRIES));
        assert!(parse_object(long.as_bytes()).is_none());
    }

    #[test]
    fn written_strings_read_back() {
        let s = "a\"b\\c\n\u{1}\u{e9}/";
        let mut out = String::from("{\"k\":");
        write_str(&mut out, s);
        out.push('}');
        assert_eq!(out, "{\"k\":\"a\\\"b\\\\c\\n\\u0001\u{e9}/\"}");
        let v = parse_object(out.as_bytes()).unwrap();
        assert_eq!(v.get("k"), Some(&Value::Str(s.into())));
    }
}
