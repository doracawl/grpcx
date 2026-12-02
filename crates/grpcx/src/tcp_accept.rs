// Which accept errors a listener outlives.

use core::time::Duration;
use std::io::{Error, ErrorKind};

/// Pause before accepting again while the process or the system is
/// out of something. Linux keeps the connection in the backlog, so
/// the socket stays readable and a retry without a pause would spin;
/// macOS closes it, and the next one is accepted.
const SHORTAGE_PAUSE: Duration = Duration::from_millis(50);

// the same on every unix we run on; std has no `ErrorKind` for them
const ENFILE: i32 = 23;
const EMFILE: i32 = 24;
const ENOBUFS: i32 = if cfg!(any(target_os = "linux", target_os = "android")) {
    105
} else {
    55
};

/// How long to wait before accepting again after `e`; `None` when the
/// listener itself is broken. An attempt that failed by itself (the
/// client left before the accept, a signal) is gone from the backlog
/// and needs no pause: one would let clients that leave hold up the
/// others.
pub(super) fn retry_after(e: &Error) -> Option<Duration> {
    match e.kind() {
        ErrorKind::ConnectionAborted | ErrorKind::Interrupted => Some(Duration::ZERO),
        ErrorKind::OutOfMemory => Some(SHORTAGE_PAUSE),
        _ => match e.raw_os_error() {
            Some(EMFILE | ENFILE | ENOBUFS) => Some(SHORTAGE_PAUSE),
            _ => None,
        },
    }
}

#[cfg(all(test, feature = "transport-ws-mux"))]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::net::{TcpListener, TcpStream};
    use std::process::Command;
    use std::time::Instant;

    #[test]
    fn a_shortage_pauses_and_a_broken_listener_does_not_retry() {
        let after = |n: i32| retry_after(&Error::from_raw_os_error(n));
        let (enomem, eintr, ebadf, einval) = (12, 4, 9, 22);
        let econnaborted = if cfg!(target_os = "linux") { 103 } else { 53 };
        for n in [EMFILE, ENFILE, ENOBUFS, enomem] {
            assert_eq!(after(n), Some(SHORTAGE_PAUSE), "errno {n}");
        }
        for n in [eintr, econnaborted] {
            assert_eq!(after(n), Some(Duration::ZERO), "errno {n}");
        }
        for n in [ebadf, einval] {
            assert_eq!(after(n), None, "errno {n}");
        }
    }

    const CHILD: &str = "GRPCX_TEST_FEW_FILES";

    /// With no descriptor left an accept fails; the listener takes
    /// connections again once there is one. Runs in a process of its
    /// own, whose file limit is its own.
    #[test]
    fn a_listener_outlives_running_out_of_descriptors() {
        if std::env::var_os(CHILD).is_some() {
            return run_out_of_descriptors();
        }
        let name = concat!(
            module_path!(),
            "::a_listener_outlives_running_out_of_descriptors"
        );
        let name = name.split_once("::").expect("crate::path").1;
        let out = Command::new("sh")
            .args(["-c", "ulimit -n 64; exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn wait(what: &str, ok: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(5);
        while !ok() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn run_out_of_descriptors() {
        let admitted = Arc::new(AtomicUsize::new(0));
        let a2 = Arc::clone(&admitted);
        let mut server = crate::Server::new();
        server.set_admit(move |_| {
            a2.fetch_add(1, Ordering::Relaxed);
            Some(Box::new(()))
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let st = Arc::clone(&stop);
        let t = std::thread::spawn(move || {
            crate::transport_common::serve_tcp_on_until(&server, listener, &st, |s| {
                s.accept_ws_mux()
            })
        });
        let _first = TcpStream::connect(addr).unwrap();
        wait("the first is taken", || {
            admitted.load(Ordering::Relaxed) == 1
        });
        // by now the listener has parked, and holds what it parks with
        std::thread::sleep(Duration::from_millis(300));
        let mut files = Vec::new();
        while let Ok(f) = std::fs::File::open("/dev/null") {
            files.push(f);
        }
        assert!(files.len() < 64, "the limit is not in force");
        files.pop();
        let _second = TcpStream::connect(addr).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(!t.is_finished(), "the listener ended");
        assert_eq!(admitted.load(Ordering::Relaxed), 1, "no descriptor for it");
        drop(files);
        // Linux still has the second one waiting, macOS closed it
        let _third = TcpStream::connect(addr).unwrap();
        let taken = if cfg!(target_os = "linux") { 3 } else { 2 };
        wait("connections are taken again", || {
            admitted.load(Ordering::Relaxed) == taken
        });
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap().unwrap();
    }
}
