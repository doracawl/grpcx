//! A WebTransport server for browser interop runs.
//!
//! Mints a short-lived ECDSA P-256 certificate, writes its
//! SHA-256 (hex) to `hash-file` for `serverCertificateHashes`,
//! and serves sessions at `/echo` on 127.0.0.1:`port` until
//! killed. In each session it echoes every stream the client
//! opens, and keeps up to four streams of its own open towards
//! the client, each carrying 4 KiB that the client echoes back.
//! Every 30 s it prints its resident memory and stream counts.
//!
//! ```text
//! cargo run -p grpcx --example wt_browser_server -- 4433 /tmp/wt-cert.sha256
//! ```

#[path = "common/short_cert.rs"]
mod short_cert;

use grpcx::{RpcError, WtHandler, WtSessionIo};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static ECHOED: AtomicU64 = AtomicU64::new(0);
static PUSHED: AtomicU64 = AtomicU64::new(0);
static PUSH_BAD: AtomicU64 = AtomicU64::new(0);

const PUSH_LEN: usize = 4096;
const PUSH_STREAMS: usize = 4;

#[derive(Default)]
struct Soak {
    /// client streams: bytes still to echo, peer finished
    echo: BTreeMap<u64, (Vec<u8>, bool)>,
    /// our streams: bytes still to send, bytes echoed back
    push: BTreeMap<u64, (Vec<u8>, usize)>,
    buf: Vec<u8>,
}

impl WtHandler for Soak {
    fn poll(&mut self, io: &mut WtSessionIo<'_>) -> Result<(), RpcError> {
        for sid in io.take_resets() {
            self.echo.remove(&sid);
            self.push.remove(&sid);
            io.close(sid);
        }
        while let Some(sid) = io.accept_bi() {
            self.echo.insert(sid, (Vec::new(), false));
        }
        while self.push.len() < PUSH_STREAMS {
            let sid = io.open_bi()?;
            self.push.insert(sid, (vec![0x5a; PUSH_LEN], 0));
        }
        let mut done = Vec::new();
        for (&sid, (pending, fin)) in &mut self.echo {
            self.buf.clear();
            let (_, f) = io.read(sid, &mut self.buf);
            pending.extend_from_slice(&self.buf);
            *fin |= f;
            // a write error means the client stopped the stream
            let Ok(n) = io.write(sid, pending, *fin) else {
                done.push(sid);
                continue;
            };
            pending.drain(..n);
            if *fin && pending.is_empty() {
                ECHOED.fetch_add(1, Ordering::Relaxed);
                done.push(sid);
            }
        }
        for sid in done.drain(..) {
            self.echo.remove(&sid);
            io.close(sid);
        }
        for (&sid, (unsent, back)) in &mut self.push {
            if !unsent.is_empty() {
                let Ok(n) = io.write(sid, unsent, false) else {
                    done.push(sid);
                    continue;
                };
                unsent.drain(..n);
                if unsent.is_empty() && io.write(sid, &[], true).is_err() {
                    done.push(sid);
                    continue;
                }
            }
            self.buf.clear();
            let (n, fin) = io.read(sid, &mut self.buf);
            if self.buf.iter().any(|&b| b != 0x5a) {
                PUSH_BAD.fetch_add(1, Ordering::Relaxed);
            }
            *back += n;
            if fin {
                let counter = if *back == PUSH_LEN {
                    &PUSHED
                } else {
                    &PUSH_BAD
                };
                counter.fetch_add(1, Ordering::Relaxed);
                done.push(sid);
            }
        }
        for sid in done {
            self.push.remove(&sid);
            io.close(sid);
        }
        Ok(())
    }
}

/// Resident set size in KiB (Linux), or 0.
fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, port, hash_file] = args.as_slice() else {
        eprintln!("usage: wt_browser_server <port> <hash-file>");
        std::process::exit(2);
    };
    let (tls, hex) = short_cert::h3_server_config();
    short_cert::publish_hash(hash_file, &hex);
    println!("READY port={port}");
    std::io::stdout().flush().expect("stdout");
    let start = std::time::Instant::now();
    std::thread::spawn(move || {
        loop {
            println!(
                "MEM t={}s rss_kib={} echoed={} pushed={} push_bad={}",
                start.elapsed().as_secs(),
                rss_kib(),
                ECHOED.load(Ordering::Relaxed),
                PUSHED.load(Ordering::Relaxed),
                PUSH_BAD.load(Ordering::Relaxed)
            );
            std::io::stdout().flush().expect("stdout");
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
    });
    let stop = AtomicBool::new(false);
    grpcx::serve_wt_until(
        &format!("127.0.0.1:{port}"),
        &tls,
        "/echo",
        &stop,
        Soak::default,
    )
    .expect("serve");
}
