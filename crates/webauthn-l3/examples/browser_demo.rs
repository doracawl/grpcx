//! A minimal relying party for trying registration and login in a real
//! browser. Serves one page on `http://localhost:<port>` (a secure
//! context, so WebAuthn is available) and keeps everything in memory.
//!
//! ```text
//! cargo run -p webauthn-l3 --example browser_demo [port]
//! ```
//!
//! The page has `register()` and `login()` functions; each result is
//! also printed by the server, one JSON line per ceremony.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use webauthn_l3::{Passkey, PendingAuthentication, PendingRegistration, RelyingParty};

const PAGE: &str = r#"<!doctype html>
<meta charset="utf-8">
<title>webauthn-l3 demo</title>
<button onclick="register().then(show, show)">Register</button>
<button onclick="login().then(show, show)">Log in</button>
<pre id="out"></pre>
<script>
function show(x) { document.getElementById('out').textContent += JSON.stringify(x) + '\n'; return x; }
async function post(path, body) {
  const r = await fetch(path, { method: 'POST', body: body === undefined ? '' : JSON.stringify(body) });
  const text = await r.text();
  if (!r.ok) throw new Error(path + ': ' + text);
  return JSON.parse(text);
}
async function register() {
  const options = await post('/register/start');
  const cred = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) });
  return post('/register/finish', cred.toJSON());
}
async function login() {
  const options = await post('/login/start');
  const cred = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
  return post('/login/finish', cred.toJSON());
}
</script>
"#;

#[derive(Default)]
struct State {
    pending_registration: Option<String>,
    pending_authentication: Option<String>,
    passkeys: Vec<String>,
}

fn main() -> std::io::Result<()> {
    let port: u16 = std::env::args()
        .nth(1)
        .map_or(0, |p| p.parse().expect("port"));
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let port = listener.local_addr()?.port();
    let origin = format!("http://localhost:{port}");
    let rp = RelyingParty::new("localhost", "webauthn-l3 demo", &origin);
    println!("listening {origin}");
    let mut state = State::default();
    for stream in listener.incoming() {
        let mut stream = stream?;
        let (path, body) = read_request(&mut stream)?;
        let (status, reply) = handle(&rp, &mut state, &path, &body);
        let ctype = if path == "/" {
            "text/html"
        } else {
            "application/json"
        };
        write!(
            stream,
            "HTTP/1.1 {status}\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
            reply.len()
        )?;
    }
    Ok(())
}

fn read_request(stream: &mut TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let path = line.split(' ').nth(1).unwrap_or("/").to_string();
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        r.read_line(&mut h)?;
        if h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    Ok((path, body))
}

fn handle(rp: &RelyingParty, st: &mut State, path: &str, body: &[u8]) -> (&'static str, String) {
    let result = match path {
        "/" => return ("200 OK", PAGE.to_string()),
        "/register/start" => {
            let exclude: Vec<Vec<u8>> = st
                .passkeys
                .iter()
                .map(|p| Passkey::from_json(p.as_bytes()).map(|p| p.id))
                .collect::<Result<_, _>>()
                .expect("stored passkey");
            rp.start_registration(b"demo-user", "demo", "Demo User", &exclude)
                .map(|(options, pending)| {
                    st.pending_registration = Some(pending.to_json());
                    options
                })
        }
        "/register/finish" => st
            .pending_registration
            .take()
            .ok_or(webauthn_l3::Error::StoredJson)
            .and_then(|p| PendingRegistration::from_json(p.as_bytes()))
            .and_then(|p| rp.finish_registration(body, &p))
            .map(|pk| {
                let json = pk.to_json();
                st.passkeys.push(json.clone());
                format!(r#"{{"registered":{json}}}"#)
            }),
        "/login/start" => st
            .passkeys
            .iter()
            .map(|p| Passkey::from_json(p.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .and_then(|pks| rp.start_authentication(&pks))
            .map(|(options, pending)| {
                st.pending_authentication = Some(pending.to_json());
                options
            }),
        "/login/finish" => st
            .pending_authentication
            .take()
            .ok_or(webauthn_l3::Error::StoredJson)
            .and_then(|p| PendingAuthentication::from_json(p.as_bytes()))
            .and_then(|p| rp.finish_authentication(body, &p))
            .map(|r| {
                for stored in &mut st.passkeys {
                    let mut pk = Passkey::from_json(stored.as_bytes()).expect("stored passkey");
                    if pk.update(&r) {
                        *stored = pk.to_json();
                    }
                }
                format!(
                    r#"{{"authenticated":{{"credentialId":"{}","userVerified":{},"signCount":{},"counterRegressed":{},"backupEligible":{},"backupState":{}}}}}"#,
                    webauthn_l3::b64url::encode(&r.credential_id),
                    r.user_verified,
                    r.sign_count,
                    r.counter_regressed(),
                    r.backup_eligible,
                    r.backup_state
                )
            }),
        _ => return ("404 Not Found", "{}".to_string()),
    };
    match result {
        Ok(json) => {
            if path.ends_with("/finish") {
                println!("{json}");
            }
            ("200 OK", json)
        }
        Err(e) => {
            println!(r#"{{"error":"{path}: {e}"}}"#);
            ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#))
        }
    }
}
