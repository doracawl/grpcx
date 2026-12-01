// The connection tasks a serve loop has running, so stopping it
// can wait for them to end without polling.

use core::time::Duration;
use std::sync::{Condvar, Mutex};

#[derive(Default)]
pub(crate) struct LiveTasks {
    n: Mutex<usize>,
    cv: Condvar,
}

impl LiveTasks {
    pub(crate) fn enter(&self) {
        *self.n.lock().expect("live tasks") += 1;
    }

    pub(crate) fn exit(&self) {
        let mut n = self.n.lock().expect("live tasks");
        *n -= 1;
        if *n == 0 {
            self.cv.notify_all();
        }
    }

    /// Block until no task runs, at most `max`.
    pub(crate) fn wait_idle(&self, max: Duration) {
        let n = self.n.lock().expect("live tasks");
        let _ = self.cv.wait_timeout_while(n, max, |n| *n > 0);
    }
}
