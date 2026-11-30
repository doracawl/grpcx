//! The validity window of an X.509 certificate (RFC 5280 §4.1.2.5),
//! read straight from its DER — only the fields up to `validity`
//! are walked.

/// Why the validity window could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadDer;

/// One DER element: `(tag, contents, rest)`.
fn tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8]), BadDer> {
    let (&tag, rest) = buf.split_first().ok_or(BadDer)?;
    let (&first, rest) = rest.split_first().ok_or(BadDer)?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return Err(BadDer);
        }
        let len = rest[..n].iter().fold(0usize, |a, &b| (a << 8) | b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(BadDer);
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

/// `(not_before, not_after)` as Unix seconds.
///
/// # Errors
/// [`BadDer`] when the certificate does not parse that far.
pub fn validity(cert_der: &[u8]) -> Result<(i64, i64), BadDer> {
    let (_, cert, _) = tlv(cert_der)?;
    let (_, tbs, _) = tlv(cert)?;
    let mut rest = tbs;
    let (tag, _, r) = tlv(rest)?;
    if tag == 0xa0 {
        rest = r; // explicit version
    }
    for _ in 0..3 {
        // serialNumber, signature, issuer
        rest = tlv(rest)?.2;
    }
    let (_, val, _) = tlv(rest)?;
    let (t1, v1, r) = tlv(val)?;
    let (t2, v2, _) = tlv(r)?;
    Ok((time(t1, v1)?, time(t2, v2)?))
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime
/// (`YYYYMMDDHHMMSSZ`) to Unix seconds.
fn time(tag: u8, v: &[u8]) -> Result<i64, BadDer> {
    let digits = |s: &[u8]| -> Result<i64, BadDer> {
        s.iter().try_fold(0i64, |a, &c| {
            if c.is_ascii_digit() {
                Ok(a * 10 + (c - b'0') as i64)
            } else {
                Err(BadDer)
            }
        })
    };
    let (year, rest) = match (tag, v.len()) {
        (0x17, 13) => {
            let yy = digits(&v[..2])?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &v[2..])
        }
        (0x18, 15) => (digits(&v[..4])?, &v[4..]),
        _ => return Err(BadDer),
    };
    if rest[10] != b'Z' {
        return Err(BadDer);
    }
    let (mo, d) = (digits(&rest[0..2])?, digits(&rest[2..4])?);
    let (h, mi, s) = (
        digits(&rest[4..6])?,
        digits(&rest[6..8])?,
        digits(&rest[8..10])?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return Err(BadDer);
    }
    Ok(days_from_civil(year, mo, d) * 86_400 + h * 3600 + mi * 60 + s)
}

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (H. Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_formats() {
        assert_eq!(time(0x17, b"700101000000Z"), Ok(0));
        assert_eq!(time(0x17, b"491231235959Z"), Ok(2_524_607_999));
        assert_eq!(time(0x18, b"20000301000000Z"), Ok(951_868_800));
        assert_eq!(time(0x17, b"700101000000+"), Err(BadDer));
        assert_eq!(time(0x17, b"701301000000Z"), Err(BadDer));
        assert_eq!(time(0x02, b"700101000000Z"), Err(BadDer));
    }

    #[test]
    fn truncated_der_is_rejected() {
        assert_eq!(validity(&[0x30, 0x82, 0x01]), Err(BadDer));
        assert_eq!(validity(&[]), Err(BadDer));
    }
}
