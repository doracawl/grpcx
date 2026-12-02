//! Waiting on a counter without reading a clock against a latency.

use std::time::{Duration, Instant};

/// Wait up to 20 s until `f` reads more than zero: a starved
/// sender that has not started yet would otherwise read as one
/// that stalled.
pub fn started(what: &str, f: impl Fn() -> u64) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while f() == 0 {
        assert!(Instant::now() < deadline, "{what} never sent");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Wait until `f` reads the same value for `quiet`, up to `max`;
/// returns the settled value.
pub fn settle(quiet: Duration, max: Duration, mut f: impl FnMut() -> u64) -> u64 {
    let end = Instant::now() + max;
    let mut last = f();
    let mut since = Instant::now();
    while Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
        let v = f();
        if v != last {
            last = v;
            since = Instant::now();
        } else if since.elapsed() >= quiet {
            return v;
        }
    }
    panic!("value kept changing: {last}");
}
