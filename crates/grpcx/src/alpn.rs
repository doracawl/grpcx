// ALPN negotiation + Alt-Svc (pure functions — SPEC.md
// § ALPN negotiation strategy).

use crate::{ALPN_H3, ALPN_WS_MUX, TransportKind};
use alloc::string::String;

/// Pick the transport for a connection given both sides'
/// ALPN offers: `grpcx/h3` preferred, `grpcx/ws-mux`
/// fallback, `None` when no token matches (HTTP/2 is NOT
/// a fallback target per the charter).
pub fn select_alpn_transport(client: &[&str], server: &[&str]) -> Option<TransportKind> {
    let both = |tok: &str| client.contains(&tok) && server.contains(&tok);
    if both(ALPN_H3) {
        Some(TransportKind::H3)
    } else if both(ALPN_WS_MUX) {
        Some(TransportKind::WsMux)
    } else {
        None
    }
}

/// Render the `Alt-Svc` header advertising the
/// WebTransport/H3 endpoint to browsers (SPEC.md):
/// `h3-grpcx=":4433"; ma=86400`.
pub fn build_alt_svc_header(port: u16, max_age_secs: u32) -> String {
    let mut s = String::from("h3-grpcx=\":");
    push_u32(&mut s, u32::from(port));
    s.push_str("\"; ma=");
    push_u32(&mut s, max_age_secs);
    s
}

/// Parse the port out of an `Alt-Svc` header produced by
/// [`build_alt_svc_header`] (or any `h3-grpcx=":PORT"`
/// form). `None` when the token is absent or malformed.
pub fn parse_alt_svc_header(value: &str) -> Option<u16> {
    let rest = value.split("h3-grpcx=\":").nth(1)?;
    let port_str = rest.split('"').next()?;
    port_str.parse().ok()
}

fn push_u32(s: &mut String, mut n: u32) {
    let mut buf = [0u8; 10];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for &b in &buf[i..] {
        s.push(b as char);
    }
}
