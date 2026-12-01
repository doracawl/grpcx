//! [`Notify`] — a single-waiter wake signal with a stored permit, and
//! [`race`], which waits on two futures at once.
//!
//! A connection loop parks on "a datagram arrived OR the application
//! did something" without polling: the application side calls
//! [`Notify::notify`], the loop awaits [`Notify::notified`] raced against
//! its socket or inbox. A notification sent while nobody waits is kept as
//! one permit, so a wake between the loop's last check and its park is
//! never lost; several notifications before the next wait collapse into
//! one. Only the task that registered last is woken.

extern crate std;

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

/// Wake signal for one waiting task. See the module docs.
#[derive(Default)]
pub struct Notify {
    state: Mutex<State>,
    wakes: AtomicU64,
}

#[derive(Default)]
struct State {
    permit: bool,
    waiter: Option<Waker>,
}

impl Notify {
    /// A signal with no permit and no waiter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Wake the waiting task, or leave a permit for the next wait.
    pub fn notify(&self) {
        let waiter = {
            let mut st = self.state.lock().unwrap();
            st.permit = true;
            st.waiter.take()
        };
        if let Some(w) = waiter {
            self.wakes.fetch_add(1, Ordering::Relaxed);
            w.wake();
        }
    }

    /// Resolve once a permit is available, consuming it.
    pub fn notified(&self) -> Notified<'_> {
        Notified { notify: self }
    }

    /// Take a pending permit without waiting; `true` if there was one.
    pub fn try_take(&self) -> bool {
        core::mem::take(&mut self.state.lock().unwrap().permit)
    }

    /// How many times [`notify`](Self::notify) woke a parked waiter
    /// (permits left for a later wait are not counted).
    pub fn wakes(&self) -> u64 {
        self.wakes.load(Ordering::Relaxed)
    }
}

/// Future returned by [`Notify::notified`].
pub struct Notified<'a> {
    notify: &'a Notify,
}

impl Future for Notified<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut st = self.notify.state.lock().unwrap();
        if core::mem::take(&mut st.permit) {
            st.waiter = None;
            return Poll::Ready(());
        }
        match &mut st.waiter {
            Some(w) if w.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
        Poll::Pending
    }
}

/// Which of the two raced futures finished first.
#[derive(Debug, PartialEq, Eq)]
pub enum Either<A, B> {
    /// The first future finished.
    Left(A),
    /// The second future finished.
    Right(B),
}

/// Wait for whichever of `a` and `b` finishes first; the other is
/// dropped. `a` is polled first, so it wins when both are ready.
pub fn race<A: Future, B: Future>(a: A, b: B) -> Race<A, B> {
    Race { a, b }
}

/// Future returned by [`race`].
pub struct Race<A, B> {
    a: A,
    b: B,
}

impl<A: Future, B: Future> Future for Race<A, B> {
    type Output = Either<A::Output, B::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: structural pinning — `a` and `b` are never moved out
        // of the pinned `Race`.
        let this = unsafe { self.get_unchecked_mut() };
        let a = unsafe { Pin::new_unchecked(&mut this.a) };
        if let Poll::Ready(v) = a.poll(cx) {
            return Poll::Ready(Either::Left(v));
        }
        let b = unsafe { Pin::new_unchecked(&mut this.b) };
        if let Poll::Ready(v) = b.poll(cx) {
            return Poll::Ready(Either::Right(v));
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;

    #[test]
    fn a_permit_left_before_the_wait_is_taken_once() {
        let n = Notify::new();
        n.notify();
        n.notify();
        crate::block_on(n.notified());
        assert!(!n.try_take());
        assert_eq!(n.wakes(), 0);
    }

    #[test]
    fn a_notify_from_another_thread_wakes_the_parked_waiter_once() {
        let n = Arc::new(Notify::new());
        let n2 = Arc::clone(&n);
        let t = std::thread::spawn(move || {
            std::thread::sleep(core::time::Duration::from_millis(30));
            n2.notify();
        });
        crate::block_on(n.notified());
        t.join().unwrap();
        assert_eq!(n.wakes(), 1);
    }

    #[test]
    fn race_returns_the_ready_side_and_prefers_the_first() {
        let n = Notify::new();
        n.notify();
        let r = crate::block_on(race(core::future::pending::<()>(), n.notified()));
        assert_eq!(r, Either::Right(()));
        let r = crate::block_on(race(core::future::ready(1), core::future::ready(2)));
        assert_eq!(r, Either::Left(1));
    }
}
