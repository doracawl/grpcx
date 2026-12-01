//! Fd readiness as a future, on whichever runtime polls it. Each
//! registration is one-shot (see the executor module notes).

use super::{CURRENT, IoEntry, current};
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use grpcx_io::{Interest, RawFd, SourceFd, Token};

/// Return a future that completes when `fd` becomes readable.
///
/// Registers `fd` with the current runtime's reactor one-shot. The
/// fd must stay valid until the future completes or is dropped.
///
/// # Panics
///
/// The returned future panics on first poll if awaited outside a
/// [`block_on`](crate::block_on) context.
pub fn readable(fd: RawFd) -> Readable {
    ready(fd, Interest::READABLE)
}

/// [`readable`] for any `interest`: resolves once `fd` is ready for
/// one of its kinds (e.g. `READABLE.add(WRITABLE)` wakes a loop that
/// waits for inbound bytes or for room to send).
pub fn ready(fd: RawFd, interest: Interest) -> Readable {
    Readable {
        fd,
        interest,
        token: None,
        mt: false,
    }
}

/// Future returned by [`readable`] and [`ready`]. Resolves once the
/// fd is ready.
pub struct Readable {
    fd: RawFd,
    interest: Interest,
    token: Option<usize>,
    /// True once registered on a multi-thread runtime (vs current-thread).
    mt: bool,
}

impl Future for Readable {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();

        if let Some(token) = this.token {
            // Still mapped: not fired yet (refresh the waker and stay
            // pending); gone: the runtime fired and deregistered it.
            if this.mt {
                return match crate::runtime::refresh_ready_mt(token, cx.waker().clone()) {
                    Some(true) => Poll::Pending,
                    _ => {
                        this.token = None;
                        Poll::Ready(())
                    }
                };
            }
            let inner = current();
            let mut io = inner.io.borrow_mut();
            if let Some(entry) = io.map.get_mut(&token) {
                entry.waker = cx.waker().clone();
                return Poll::Pending;
            }
            this.token = None;
            return Poll::Ready(());
        }

        // first poll: prefer a multi-thread runtime's shared reactor
        if let Some(token) =
            crate::runtime::register_ready_mt(this.fd, this.interest, cx.waker().clone())
        {
            this.mt = true;
            this.token = Some(token);
            return Poll::Pending;
        }

        let inner = current();
        let token = inner.io.borrow_mut().alloc();
        let mut source = SourceFd::new(this.fd);
        inner
            .registry
            .register(&mut source, Token(token), this.interest)
            .expect("grpcx-rt: reactor register failed");
        inner.io.borrow_mut().map.insert(
            token,
            IoEntry {
                fd: this.fd,
                waker: cx.waker().clone(),
            },
        );
        this.token = Some(token);
        Poll::Pending
    }
}

impl Drop for Readable {
    fn drop(&mut self) {
        let Some(token) = self.token else { return };
        if self.mt {
            crate::runtime::deregister_ready_mt(token, self.fd);
            return;
        }
        // deregister if still pending; the runtime may already be gone
        let _ = CURRENT.try_with(|c| {
            if let Some(inner) = c.borrow().as_ref() {
                let inner = alloc::rc::Rc::clone(inner);
                if inner.io.borrow_mut().map.remove(&token).is_some() {
                    let mut source = SourceFd::new(self.fd);
                    let _ = inner.registry.deregister(&mut source);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::{Runtime, block_on, timeout};
    use core::time::Duration;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    /// Fill `s` until the kernel refuses more.
    fn fill(s: &mut UnixStream) {
        s.set_nonblocking(true).unwrap();
        let chunk = [0u8; 16 * 1024];
        while s.write(&chunk).is_ok() {}
    }

    fn drain(s: &mut UnixStream) {
        s.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 64 * 1024];
        while s.read(&mut buf).is_ok_and(|n| n > 0) {}
    }

    /// A full socket is not writable until its peer reads; then the
    /// waiter wakes. On both runtimes.
    #[test]
    fn writable_waits_for_room() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        fill(&mut a);
        let fd = a.as_raw_fd();
        block_on(async {
            let r = timeout(Duration::from_millis(50), ready(fd, Interest::WRITABLE)).await;
            assert!(r.is_err(), "a full socket reported room");
        });
        drain(&mut b);
        block_on(async {
            let r = timeout(Duration::from_secs(5), ready(fd, Interest::WRITABLE)).await;
            assert!(r.is_ok(), "room never reported");
        });

        fill(&mut a);
        let rt = Runtime::new(2).unwrap();
        let waiter = rt.spawn(async move {
            timeout(Duration::from_secs(5), ready(fd, Interest::WRITABLE))
                .await
                .is_ok()
        });
        std::thread::sleep(Duration::from_millis(50));
        drain(&mut b);
        assert!(
            rt.block_on(waiter),
            "room never reported on the worker pool"
        );
    }

    /// One registration for both kinds: a readable fd wakes a waiter
    /// that also waits for room.
    #[test]
    fn readable_or_writable_wakes_on_either() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        fill(&mut a);
        b.write_all(b"x").unwrap();
        let fd = a.as_raw_fd();
        block_on(async {
            let both = Interest::READABLE.add(Interest::WRITABLE);
            let r = timeout(Duration::from_secs(5), ready(fd, both)).await;
            assert!(r.is_ok(), "readable fd did not wake");
        });
    }
}
