use super::{Inner, TICK_MS, TimerEntry, UNPARK_TOKEN, WakeTarget, make_waker, set_current};
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::Ordering;
use core::task::{Context, Poll};
use core::time::Duration;
use grpcx_io::{Events, IoResult, SourceFd};

/// Run `future` to completion on the current thread, returning its
/// output.
///
/// Driven by `grpcx-io`'s `Poll` (design intent #8): when neither the
/// root future nor any spawned task can make progress, the driver
/// blocks in `Poll::poll` until the reactor reports IO readiness — no
/// busy-loop, no condvar.
///
/// # Panics
///
/// Panics if called re-entrantly or if the reactor fails to initialize
/// or poll.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let inner = Inner::new().expect("grpcx-rt: reactor init failed");
    drive(future, inner).expect("grpcx-rt: reactor poll failed")
}

/// Run a future on the current thread, reporting reactor failures.
///
/// # Errors
/// The reactor could not initialize, or it failed while polling.
///
/// # Panics
/// Panics if called re-entrantly.
pub fn try_block_on<F: Future>(future: F) -> IoResult<F::Output> {
    drive(future, Inner::new()?)
}

fn drive<F: Future>(future: F, inner: Inner) -> IoResult<F::Output> {
    let inner = Rc::new(inner);
    let _guard = set_current(Rc::clone(&inner));

    let mut fut = Box::pin(future);
    let root_waker = make_waker(WakeTarget::Root, Arc::clone(&inner.sched));
    inner.sched.root_woken.store(true, Ordering::Release);
    let mut events = Events::with_capacity(256);

    loop {
        if inner.sched.root_woken.swap(false, Ordering::AcqRel) {
            let mut cx = Context::from_waker(&root_waker);
            if let Poll::Ready(value) = fut.as_mut().poll(&mut cx) {
                return Ok(value);
            }
        }

        // Drain woken spawned tasks.
        loop {
            let next = inner.sched.run.lock().unwrap().pop_front();
            let Some(id) = next else { break };
            poll_task(&inner, id);
        }

        // Fire any due timers, waking their waiters.
        fire_due_timers(&inner);

        // The root or a task may have been woken (by the task drain
        // above or a timer that just fired).
        if inner.sched.root_woken.load(Ordering::Acquire)
            || !inner.sched.run.lock().unwrap().is_empty()
        {
            continue;
        }

        poll_reactor(&inner, &mut events)?;
    }
}

fn poll_reactor(inner: &Inner, events: &mut Events) -> IoResult<()> {
    // Nothing runnable. Block on the reactor until IO readiness, a
    // cross-thread unpark, or the next timer deadline. The unparker
    // is always registered, so `poll` always has something to wait
    // on; a future awaiting a cross-thread wake (e.g. a channel send
    // from another thread) legitimately blocks here until it comes —
    // like tokio, the runtime can block indefinitely on such a wait.
    let now = inner.now_tick();
    let next_timer = inner.timer.borrow().next_deadline();
    let timeout =
        next_timer.map(|deadline| Duration::from_millis(deadline.saturating_sub(now) * TICK_MS));

    inner.reactor.borrow_mut().poll(events, timeout)?;

    // Collect fired tokens first to avoid overlapping borrows.
    let mut fired: Vec<usize> = Vec::new();
    for event in &*events {
        fired.push(event.token().0);
    }
    for token in fired {
        if token == UNPARK_TOKEN {
            // Cross-thread unpark — drain and re-arm; the woken work
            // is already on the run queue / root flag.
            let _ = inner.sched.unparker.reset();
            continue;
        }
        let entry = inner.io.borrow_mut().map.remove(&token);
        if let Some(entry) = entry {
            // One-shot: deregister so a level-triggered backend does
            // not re-fire before the waiter re-registers.
            let mut source = SourceFd::new(entry.fd);
            let _ = inner.registry.deregister(&mut source);
            entry.waker.wake();
        }
    }
    Ok(())
}

fn poll_task(inner: &Rc<Inner>, id: usize) {
    let Some(mut task) = inner.tasks.borrow_mut().take(id) else {
        return; // already completed or not a live task
    };
    let waker = make_waker(WakeTarget::Task(id), Arc::clone(&inner.sched));
    let mut cx = Context::from_waker(&waker);
    match task.as_mut().poll(&mut cx) {
        Poll::Ready(()) => inner.tasks.borrow_mut().remove(id),
        Poll::Pending => inner.tasks.borrow_mut().restore(id, task),
    }
}

/// Advance the timer wheel to the current tick, marking each fired
/// timer done and waking its waiter.
fn fire_due_timers(inner: &Rc<Inner>) {
    let now = inner.now_tick();
    let mut fired: Vec<TimerEntry> = Vec::new();
    inner.timer.borrow_mut().advance(now, &mut fired);
    for entry in fired {
        entry.done.store(true, Ordering::Release);
        entry.waker.wake();
    }
}
