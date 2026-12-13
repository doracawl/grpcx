//! Shared Linux and Android epoll backend. On Linux, the io_uring
//! completion ring is available alongside epoll.

mod epoll;
#[cfg(target_os = "linux")]
mod io_uring;
mod raw;
mod source_fd;
pub mod udp_batch;
mod waker;

#[cfg(test)]
mod tests;

pub(crate) use epoll::{Selector, epoll_events_to_ready, read_event};
#[cfg(target_os = "linux")]
pub use io_uring::{Cqe, Ring, Sqe};
pub(crate) use raw::EpollEvent;
pub use raw::RawFd;
pub use source_fd::SourceFd;
pub(crate) use waker::Waker;

/// Helpers reachable from external `benches/` (and only from there).
///
/// Wrapped over `pub(crate)` syscalls so the crate's public surface
/// stays narrow. `#[doc(hidden)]` keeps them out of rendered docs.
#[doc(hidden)]
pub mod __bench_helpers {
    use super::raw;
    use crate::IoResult;

    /// Raw file descriptor.
    pub type RawFd = raw::RawFd;
    /// `O_CLOEXEC` open-flag value.
    pub const O_CLOEXEC: i32 = raw::O_CLOEXEC;

    /// `pipe2(flags)` — returns `(read_end, write_end)`.
    pub fn pipe2(flags: i32) -> IoResult<(RawFd, RawFd)> {
        raw::pipe2(flags)
    }

    /// `write(fd, buf)` — returns bytes written.
    pub fn write(fd: RawFd, buf: &[u8]) -> IoResult<usize> {
        raw::write(fd, buf)
    }

    /// `read(fd, buf)` — returns bytes read.
    pub fn read(fd: RawFd, buf: &mut [u8]) -> IoResult<usize> {
        raw::read(fd, buf)
    }

    /// `close(fd)`.
    pub fn close(fd: RawFd) -> IoResult<()> {
        raw::close(fd)
    }
}
