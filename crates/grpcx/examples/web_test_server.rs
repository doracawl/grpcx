//! Test server for the browser client's suite (`ts/packages/grpcx-web`).
//!
//! `web_test_server <ws-mux addr> <tcp-mux addr> [<wt addr> <hash-file>]`
//! serves `test.v1.Shapes` over grpcx/ws-mux (what the browser's WebSocket
//! fallback speaks), over grpcx/tcp-mux (the record shell the WebTransport
//! mapping carries on each stream) and, given the last two arguments, over
//! WebTransport (`listen_wt`, path `/grpcx`) with a short-lived certificate
//! whose SHA-256 goes to `hash-file`, until killed.

#[path = "common/short_cert.rs"]
mod short_cert;

use grpcx::{Metadata, RpcError, Server, Service, Status, StatusCode};

struct Shapes;

fn status(code: StatusCode, message: &str) -> RpcError {
    RpcError::Status(Status {
        code,
        message: message.to_string(),
    })
}

fn number(bytes: &[u8]) -> Result<u64, RpcError> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| status(StatusCode::InvalidArgument, "expected a decimal number"))
}

impl Service for Shapes {
    fn name(&self) -> &str {
        "test.v1.Shapes"
    }

    fn dispatch(&self, _: &str, _: &Metadata, _: &[u8]) -> Result<(Vec<u8>, Metadata), RpcError> {
        Err(status(StatusCode::Internal, "streaming dispatch only"))
    }

    fn dispatch_streaming(
        &self,
        method: &str,
        _metadata: &Metadata,
        requests: &[Vec<u8>],
    ) -> Result<(Vec<Vec<u8>>, Metadata), RpcError> {
        let first = requests.first().cloned().unwrap_or_default();
        let none = Metadata::default();
        match method {
            "Echo" => Ok((vec![first], none)),
            // three copies of the request, suffixed 0..2
            "Fanout" => Ok((
                (0..3u8)
                    .map(|i| [first.as_slice(), &[b'0' + i]].concat())
                    .collect(),
                none,
            )),
            // n messages of 64 KiB, n given as a decimal request
            "Big" => {
                let n = number(&first)?.min(4096);
                Ok((
                    (0..n).map(|i| vec![(i % 251) as u8; 64 * 1024]).collect(),
                    none,
                ))
            }
            "Collect" => Ok((vec![requests.concat()], none)),
            // message count and total bytes, as "count/bytes"
            "Sum" => {
                let bytes: usize = requests.iter().map(Vec::len).sum();
                Ok((
                    vec![format!("{}/{bytes}", requests.len()).into_bytes()],
                    none,
                ))
            }
            "Chat" => Ok((
                requests
                    .iter()
                    .map(|r| [b"re:".as_slice(), r].concat())
                    .collect(),
                none,
            )),
            "Trailing" => Ok((
                vec![first],
                Metadata {
                    headers: vec![("x-t".to_string(), b"v".to_vec())],
                },
            )),
            "Fail" => Err(status(
                StatusCode::PermissionDenied,
                "denied: \u{738b} 100%",
            )),
            // sleeps the given milliseconds, then echoes
            "Slow" => {
                std::thread::sleep(std::time::Duration::from_millis(
                    number(&first)?.min(30_000),
                ));
                Ok((vec![first], none))
            }
            _ => Err(status(StatusCode::Unimplemented, "unknown method")),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (ws_addr, tcp_addr, wt) = match args.as_slice() {
        [_, ws, tcp] => (ws, tcp, None),
        [_, ws, tcp, wt, hash_file] => (ws, tcp, Some((wt, hash_file))),
        _ => {
            eprintln!(
                "usage: web_test_server <ws-mux addr> <tcp-mux addr> [<wt addr> <hash-file>]"
            );
            std::process::exit(2);
        }
    };
    let mut server = Server::new();
    server.register(Box::new(Shapes));
    let wt = wt.map(|(addr, hash_file)| {
        let (tls, hex) = short_cert::h3_server_config();
        short_cert::publish_hash(hash_file, &hex);
        (addr, tls)
    });
    std::thread::scope(|s| {
        s.spawn(|| server.listen_ws_mux(ws_addr).expect("ws-mux listener"));
        s.spawn(|| server.listen_tcp_mux(tcp_addr).expect("tcp-mux listener"));
        if let Some((addr, tls)) = &wt {
            s.spawn(|| server.listen_wt(addr, tls).expect("wt listener"));
        }
    });
}
