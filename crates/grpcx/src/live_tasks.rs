// The connection tasks a serve loop has running, so stopping it
// can wait for them to end without polling.

use alloc::sync::Arc;
use core::time::Duration;
use std::sync::{Condvar, Mutex};

#[derive(Default)]
pub(crate) struct LiveTasks {
    n: Mutex<usize>,
    cv: Condvar,
}

/// One task, counted until this is dropped: a task that holds it is
/// counted out however it ends, by a panic too.
pub(crate) struct Running(Arc<LiveTasks>);

impl Drop for Running {
    fn drop(&mut self) {
        let mut n = self.0.n.lock().expect("live tasks");
        *n -= 1;
        if *n == 0 {
            self.0.cv.notify_all();
        }
    }
}

impl LiveTasks {
    pub(crate) fn enter(self: &Arc<Self>) -> Running {
        *self.n.lock().expect("live tasks") += 1;
        Running(Arc::clone(self))
    }

    /// Tasks that have not ended, run yet or not.
    #[cfg(feature = "transport-h3")]
    pub(crate) fn count(&self) -> usize {
        *self.n.lock().expect("live tasks")
    }

    /// Block until no task runs, at most `max`.
    pub(crate) fn wait_idle(&self, max: Duration) {
        let n = self.n.lock().expect("live tasks");
        let _ = self.cv.wait_timeout_while(n, max, |n| *n > 0);
    }
}
