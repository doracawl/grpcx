//! Streaming soak: one bidi call echoing continuously both ways
//! for a while, beside a call whose client never reads (the
//! server's sends stall) and a call whose server never reads
//! (the client's sends stall). Prints the process RSS every 10 s
//! and, at the end, first / last / max and the messages echoed.
//!
//! Every allocation is counted, so each sample also shows the bytes
//! live on the heap and, per power-of-two size class, how many
//! blocks are live: RSS that rises while live bytes stay flat is
//! the allocator's, not ours.
//!
//! `cargo run --release -p grpcx --example stream_soak -- <h3|ws> <seconds> [nostall]`

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use grpcx::{
    ALPN_H3, CallFuture, Metadata, Method, RpcKind, Server, Status, StatusCode, StreamChannel,
    StreamRx, StreamTx, StreamingService,
};
use grpcx_crypto::TlsConfig;

const MSG: usize = 1024;

mod counting {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    pub struct Counting;

    pub static LIVE: AtomicUsize = AtomicUsize::new(0);
    /// Live blocks per size class: class `c` holds sizes in
    /// `(2^(c-1), 2^c]`.
    pub static BLOCKS: [AtomicUsize; 40] = [const { AtomicUsize::new(0) }; 40];

    fn class(size: usize) -> usize {
        (usize::BITS - size.saturating_sub(1).leading_zeros()).min(39) as usize
    }

    fn add(size: usize) {
        LIVE.fetch_add(size, Relaxed);
        BLOCKS[class(size)].fetch_add(1, Relaxed);
    }

    fn sub(size: usize) {
        LIVE.fetch_sub(size, Relaxed);
        BLOCKS[class(size)].fetch_sub(1, Relaxed);
    }

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let p = unsafe { System.alloc(l) };
            if !p.is_null() {
                add(l.size());
            }
            p
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            let p = unsafe { System.alloc_zeroed(l) };
            if !p.is_null() {
                add(l.size());
            }
            p
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            sub(l.size());
            unsafe { System.dealloc(p, l) }
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
            let q = unsafe { System.realloc(p, l, new) };
            if !q.is_null() {
                sub(l.size());
                add(new);
            }
            q
        }
    }

    /// `class:blocks` for every class with live blocks.
    pub fn classes() -> String {
        let mut v = Vec::new();
        for (c, b) in BLOCKS.iter().enumerate() {
            let n = b.load(Relaxed);
            if n > 0 {
                v.push(format!("{c}:{n}"));
            }
        }
        v.join(",")
    }
}

#[global_allocator]
static ALLOC: counting::Counting = counting::Counting;

struct Soak;

fn cancelled(_: grpcx::RpcError) -> Status {
    Status {
        code: StatusCode::Cancelled,
        message: "stream failed".into(),
    }
}

impl StreamingService for Soak {
    fn name(&self) -> &str {
        "soak.v1.Soak"
    }

    fn call(&self, method: &str, _md: &Metadata, tx: StreamTx, rx: StreamRx) -> CallFuture {
        match method {
            "Echo" => Box::pin(async move {
                while let Some(m) = rx.recv().await.map_err(cancelled)? {
                    tx.send(&m).await.map_err(cancelled)?;
                }
                Ok(Metadata::default())
            }),
            "Flood" => Box::pin(async move {
                let m = [7u8; MSG];
                loop {
                    tx.send(&m).await.map_err(cancelled)?;
                }
            }),
            // never reads: waits on a signal nobody sends (the wait
            // keeps the task registered, so it is not dropped)
            _ => Box::pin(async move {
                let never = grpcx_rt::Notify::new();
                never.notified().await;
                drop((tx, rx));
                Ok(Metadata::default())
            }),
        }
    }
}

fn rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let s = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = s.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }
}

fn method(name: &str) -> Method {
    Method {
        service: "soak.v1.Soak".into(),
        method: name.into(),
        kind: RpcKind::BidirectionalStreaming,
    }
}

fn tls_pair() -> (TlsConfig, TlsConfig) {
    let params = rcgen::CertificateParams::new(vec!["soak.example".to_string()]).unwrap();
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let (der, key) = (cert.der().to_vec(), kp.serialize_der());
    let mut server = TlsConfig::server(&[&der], &key).unwrap();
    server.set_alpn(&[ALPN_H3.as_bytes()]);
    let mut client = TlsConfig::client();
    client.add_root_cert(&der).unwrap();
    client.set_alpn(&[ALPN_H3.as_bytes()]);
    (client, server)
}

fn connect(kind: &str, addr: &str, tls: &TlsConfig) -> StreamChannel {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let ch = if kind == "h3" {
            StreamChannel::connect_h3(addr, tls, "soak.example", None)
        } else {
            StreamChannel::connect_ws_mux(addr, "soak", None)
        };
        if let Ok(ch) = ch {
            let (tx, rx) = ch.open(&method("Echo"), &Metadata::default()).unwrap();
            if tx.blocking_send(b"up").is_ok() && rx.blocking_recv().is_ok_and(|m| m.is_some()) {
                return ch;
            }
        }
        assert!(Instant::now() < end, "server never answered");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let kind = args.get(1).map_or("h3", String::as_str).to_string();
    let secs: u64 = args.get(2).map_or(600, |s| s.parse().unwrap());
    let (client_tls, server_tls) = tls_pair();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr = format!("127.0.0.1:{port}");
    let stop = Arc::new(AtomicBool::new(false));
    let mut server = Server::new();
    server.register_streaming(Box::new(Soak));
    let (s2, a2, st2, k2) = (server.clone(), addr.clone(), stop.clone(), kind.clone());
    let srv = std::thread::spawn(move || {
        if k2 == "h3" {
            s2.listen_h3_until(&a2, &server_tls, &st2).unwrap();
        } else {
            s2.listen_ws_mux_until(&a2, &st2).unwrap();
        }
    });
    let ch = Arc::new(connect(&kind, &addr, &client_tls));

    // a call the client never reads, and one the server never reads
    // (`nostall` leaves both out)
    let stalls = args.get(3).is_none_or(|a| a != "nostall");
    let stuck_sent = Arc::new(AtomicU64::new(0));
    let mut _flood = None;
    let mut _stuck_rx = None;
    if stalls {
        _flood = Some(ch.open(&method("Flood"), &Metadata::default()).unwrap());
        let (stuck_tx, stuck_rx) = ch.open(&method("Stuck"), &Metadata::default()).unwrap();
        _stuck_rx = Some(stuck_rx);
        let ss = Arc::clone(&stuck_sent);
        std::thread::spawn(move || {
            while stuck_tx.blocking_send(&[3u8; MSG]).is_ok() {
                ss.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    let (tx, rx) = ch.open(&method("Echo"), &Metadata::default()).unwrap();
    let echoed = Arc::new(AtomicU64::new(0));
    let e2 = Arc::clone(&echoed);
    let done = Arc::new(AtomicBool::new(false));
    let d2 = Arc::clone(&done);
    let sender = std::thread::spawn(move || {
        let m = [5u8; MSG];
        while !d2.load(Ordering::Relaxed) {
            tx.blocking_send(&m).unwrap();
        }
        tx.close();
    });
    let reader = std::thread::spawn(move || {
        while let Some(m) = rx.blocking_recv().unwrap() {
            assert_eq!(m.len(), MSG);
            e2.fetch_add(1, Ordering::Relaxed);
        }
    });

    let start = Instant::now();
    let mut samples = Vec::new();
    let mut live = Vec::new();
    while start.elapsed() < Duration::from_secs(secs) {
        std::thread::sleep(Duration::from_secs(10));
        let r = rss_kib();
        let l = counting::LIVE.load(Ordering::Relaxed) as u64 / 1024;
        samples.push(r);
        live.push(l);
        println!(
            "t={:>4}s rss_kib={r} live_kib={l} echoed={} stuck_sent={} classes={}",
            start.elapsed().as_secs(),
            echoed.load(Ordering::Relaxed),
            stuck_sent.load(Ordering::Relaxed),
            counting::classes()
        );
    }
    done.store(true, Ordering::Relaxed);
    sender.join().unwrap();
    reader.join().unwrap();
    let max = samples.iter().max().copied().unwrap_or(0);
    let live_max = live.iter().max().copied().unwrap_or(0);
    println!(
        "SUMMARY transport={kind} secs={secs} first_kib={} last_kib={} max_kib={max} \
         live_first_kib={} live_last_kib={} live_max_kib={live_max} echoed={} stuck_sent={}",
        samples.first().unwrap_or(&0),
        samples.last().unwrap_or(&0),
        live.first().unwrap_or(&0),
        live.last().unwrap_or(&0),
        echoed.load(Ordering::Relaxed),
        stuck_sent.load(Ordering::Relaxed)
    );
    stop.store(true, Ordering::Relaxed);
    drop(ch);
    srv.join().unwrap();
}
