//! Linux inline syscall layer — no `libc`, no `windows-sys`, no
//! other crate. Every syscall goes through `core::arch::asm!` against
//! the Linux syscall ABI directly.
//!
//! # Supported targets
//!
//! - `x86_64-unknown-linux-*`
//! - `aarch64-unknown-linux-*`
//! - `aarch64-linux-android` and `x86_64-linux-android`
//!
//! Other architectures fail to compile on Linux (intentional in
//! v0.2). FreeBSD / macOS use kqueue and live in separate `sys`
//! sub-trees added in v0.5 / v0.6.

use crate::types::{IoError, IoErrorKind, IoResult};

/// Linux raw file descriptor.
pub type RawFd = i32;

// ============================================================
// Syscall numbers — Linux uapi.
// ============================================================

#[cfg(target_arch = "x86_64")]
pub(crate) mod nr {
    pub(crate) const READ: usize = 0;
    pub(crate) const WRITE: usize = 1;
    pub(crate) const CLOSE: usize = 3;
    pub(crate) const EPOLL_CREATE1: usize = 291;
    pub(crate) const EPOLL_CTL: usize = 233;
    pub(crate) const EPOLL_PWAIT: usize = 281;
    pub(crate) const PIPE2: usize = 293;
    pub(crate) const EVENTFD2: usize = 290;
    pub(crate) const RECVMMSG: usize = 299;
    pub(crate) const SENDMMSG: usize = 307;
}

#[cfg(target_arch = "aarch64")]
pub(crate) mod nr {
    pub(crate) const READ: usize = 63;
    pub(crate) const WRITE: usize = 64;
    pub(crate) const CLOSE: usize = 57;
    pub(crate) const PIPE2: usize = 59;
    pub(crate) const EVENTFD2: usize = 19;
    pub(crate) const RECVMMSG: usize = 243;
    pub(crate) const SENDMMSG: usize = 269;
    pub(crate) const EPOLL_CREATE1: usize = 20;
    pub(crate) const EPOLL_CTL: usize = 21;
    pub(crate) const EPOLL_PWAIT: usize = 22;
}

// ============================================================
// epoll constants.
// ============================================================

pub(crate) const EPOLL_CLOEXEC: i32 = 0o2000000;
pub(crate) const EPOLL_CTL_ADD: i32 = 1;
pub(crate) const EPOLL_CTL_DEL: i32 = 2;
pub(crate) const EPOLL_CTL_MOD: i32 = 3;

pub(crate) const EPOLLIN: u32 = 0x001;
pub(crate) const EPOLLPRI: u32 = 0x002;
pub(crate) const EPOLLOUT: u32 = 0x004;
pub(crate) const EPOLLERR: u32 = 0x008;
pub(crate) const EPOLLHUP: u32 = 0x010;
pub(crate) const EPOLLRDHUP: u32 = 0x2000;
pub(crate) const EPOLLET: u32 = 1 << 31;
pub(crate) const EPOLLONESHOT: u32 = 1 << 30;

pub(crate) const O_CLOEXEC: i32 = 0o2000000;
pub(crate) const O_NONBLOCK: i32 = 0o4000;

// eventfd2 flags — same numeric values as the matching O_* flags.
/// Close-on-exec for the eventfd.
pub(crate) const EFD_CLOEXEC: i32 = O_CLOEXEC;
/// Non-blocking reads/writes on the eventfd (so draining never blocks).
pub(crate) const EFD_NONBLOCK: i32 = O_NONBLOCK;

// ============================================================
// epoll_event layout.
//
// x86_64 packs the struct (`__attribute__((packed))` in the kernel
// header) — 12 bytes total. aarch64 uses natural alignment — 16
// bytes with a 4-byte pad after `events`. Mismatching this corrupts
// the `data` field on the wrong arch.
// ============================================================

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub(crate) struct EpollEvent {
    pub(crate) events: u32,
    pub(crate) data: u64,
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct EpollEvent {
    pub(crate) events: u32,
    _pad: u32,
    pub(crate) data: u64,
}

impl EpollEvent {
    /// Build an `EpollEvent` with the given `events` mask and `data`.
    ///
    /// Hides the per-arch padding field so callers do not need to
    /// know whether the kernel layout is packed (x86_64) or padded
    /// (aarch64).
    #[inline]
    #[cfg(target_arch = "x86_64")]
    pub(crate) const fn new(events: u32, data: u64) -> Self {
        Self { events, data }
    }

    #[inline]
    #[cfg(target_arch = "aarch64")]
    pub(crate) const fn new(events: u32, data: u64) -> Self {
        Self {
            events,
            _pad: 0,
            data,
        }
    }
}

// ============================================================
// Raw syscall helpers — `core::arch::asm!`.
//
// Linux syscall return convention:
//   `-4095..=-1` → error (negated errno)
//   `>= 0`       → success
// ============================================================

#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) unsafe fn syscall4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) unsafe fn syscall6(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack, preserves_flags),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "svc 0",
            in("x8") nr,
            inlateout("x0") a1 as isize => ret,
            in("x1") a2,
            in("x2") a3,
            options(nostack, preserves_flags),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) unsafe fn syscall4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "svc 0",
            in("x8") nr,
            inlateout("x0") a1 as isize => ret,
            in("x1") a2,
            in("x2") a3,
            in("x3") a4,
            options(nostack, preserves_flags),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) unsafe fn syscall6(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "svc 0",
            in("x8") nr,
            inlateout("x0") a1 as isize => ret,
            in("x1") a2,
            in("x2") a3,
            in("x3") a4,
            in("x4") a5,
            in("x5") a6,
            options(nostack, preserves_flags),
        );
    }
    ret
}

// ============================================================
// errno mapping.
// ============================================================

fn errno_to_kind(errno: i32) -> IoErrorKind {
    match errno {
        2 => IoErrorKind::NotFound,            // ENOENT
        4 => IoErrorKind::Interrupted,         // EINTR
        9 => IoErrorKind::InvalidInput,        // EBADF — invalid fd
        11 => IoErrorKind::WouldBlock,         // EAGAIN / EWOULDBLOCK
        12 => IoErrorKind::OutOfMemory,        // ENOMEM
        13 => IoErrorKind::PermissionDenied,   // EACCES
        17 => IoErrorKind::AlreadyRegistered,  // EEXIST — epoll: fd already in set
        22 => IoErrorKind::InvalidInput,       // EINVAL
        111 => IoErrorKind::ConnectionRefused, // ECONNREFUSED (ICMP on connected UDP)
        _ => IoErrorKind::Other,
    }
}

#[inline]
pub(super) fn from_syscall_ret(ret: isize) -> IoResult<isize> {
    if ret < 0 {
        let errno = (-ret) as i32;
        Err(IoError::new(errno_to_kind(errno), errno))
    } else {
        Ok(ret)
    }
}

// ============================================================
// Safe-ish public wrappers.
// ============================================================

/// `epoll_create1(flags)` — create a new epoll instance.
pub(crate) fn epoll_create1(flags: i32) -> IoResult<RawFd> {
    // SAFETY: epoll_create1 takes a single int flag, no pointers.
    let ret = unsafe { syscall3(nr::EPOLL_CREATE1, flags as usize, 0, 0) };
    from_syscall_ret(ret).map(|r| r as RawFd)
}

/// `epoll_ctl(epfd, op, fd, event)`.
///
/// `event = None` is only legal for `EPOLL_CTL_DEL`; modern kernels
/// (>= 2.6.9) accept it there. Pass `Some(&event)` for `ADD` / `MOD`.
pub(crate) fn epoll_ctl(
    epfd: RawFd,
    op: i32,
    fd: RawFd,
    event: Option<&EpollEvent>,
) -> IoResult<()> {
    let event_ptr = match event {
        Some(e) => core::ptr::from_ref::<EpollEvent>(e) as usize,
        None => 0,
    };
    // SAFETY: when non-null, `event_ptr` borrows valid memory for
    // the syscall duration. epoll_ctl does not retain the pointer.
    let ret = unsafe {
        syscall4(
            nr::EPOLL_CTL,
            epfd as usize,
            op as usize,
            fd as usize,
            event_ptr,
        )
    };
    from_syscall_ret(ret).map(|_| ())
}

/// `epoll_pwait(epfd, events, maxevents, timeout_ms, sigmask=NULL)`.
///
/// `timeout_ms = -1` waits indefinitely; `0` returns immediately.
/// Returns the number of events written into `events`.
pub(crate) fn epoll_pwait(
    epfd: RawFd,
    events: &mut [EpollEvent],
    timeout_ms: i32,
) -> IoResult<usize> {
    // `timeout` is `int` in the kernel ABI. Cast via `isize` first so
    // negative values sign-extend; the kernel reads the low 32 bits.
    let timeout = timeout_ms as isize as usize;

    // SAFETY: `events` is valid for `events.len()` writes for the
    // syscall duration. Sigmask is NULL (size 0).
    let ret = unsafe {
        syscall6(
            nr::EPOLL_PWAIT,
            epfd as usize,
            events.as_mut_ptr() as usize,
            events.len(),
            timeout,
            0, // sigmask = NULL
            0, // sigsetsize = 0
        )
    };
    from_syscall_ret(ret).map(|n| n as usize)
}

/// `close(fd)`.
pub(crate) fn close(fd: RawFd) -> IoResult<()> {
    // SAFETY: takes an integer, no pointer.
    let ret = unsafe { syscall3(nr::CLOSE, fd as usize, 0, 0) };
    from_syscall_ret(ret).map(|_| ())
}

/// `write(fd, buf)` — exposed for conformance tests in T10.
pub(crate) fn write(fd: RawFd, buf: &[u8]) -> IoResult<usize> {
    // SAFETY: `buf` lives for the syscall duration. write takes a
    // pointer + length and does not retain either.
    let ret = unsafe { syscall3(nr::WRITE, fd as usize, buf.as_ptr() as usize, buf.len()) };
    from_syscall_ret(ret).map(|n| n as usize)
}

/// `read(fd, buf)` — exposed for conformance / bench helpers.
pub(crate) fn read(fd: RawFd, buf: &mut [u8]) -> IoResult<usize> {
    // SAFETY: `buf` is valid for `buf.len()` writes for the syscall
    // duration. read takes a pointer + length, does not retain.
    let ret = unsafe { syscall3(nr::READ, fd as usize, buf.as_mut_ptr() as usize, buf.len()) };
    from_syscall_ret(ret).map(|n| n as usize)
}

/// `pipe2(pipefd, flags)` — exposed for conformance tests in T10.
pub(crate) fn pipe2(flags: i32) -> IoResult<(RawFd, RawFd)> {
    let mut fds: [RawFd; 2] = [0; 2];
    // SAFETY: `fds` points to two valid `i32` slots for the syscall
    // duration; pipe2 writes both before returning.
    let ret = unsafe { syscall3(nr::PIPE2, fds.as_mut_ptr() as usize, flags as usize, 0) };
    from_syscall_ret(ret).map(|_| (fds[0], fds[1]))
}

/// `eventfd2(initval, flags)` — create an eventfd counter object.
///
/// Used by the cross-thread [`Waker`](crate::Waker): one `write` of a
/// `u64` makes it readable; a `read` drains the counter back to zero.
pub(crate) fn eventfd(initval: u32, flags: i32) -> IoResult<RawFd> {
    // SAFETY: scalar arguments only; no pointer is passed.
    let ret = unsafe { syscall3(nr::EVENTFD2, initval as usize, flags as usize, 0) };
    from_syscall_ret(ret).map(|r| r as RawFd)
}

#[cfg(target_os = "linux")]
#[path = "raw_io_uring.rs"]
mod io_uring;
#[cfg(target_os = "linux")]
pub(crate) use io_uring::*;
