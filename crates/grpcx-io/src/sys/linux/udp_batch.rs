//! Batch-datagram syscalls for connected nonblocking UDP sockets.

use super::raw::{RawFd, from_syscall_ret, nr, syscall4, syscall6};
use crate::IoResult;

/// `struct iovec` — LP64.
#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec {
    iov_base: *mut u8,
    iov_len: usize,
}

/// `struct msghdr` — LP64 (x86_64 and aarch64 share the
/// layout: 4 bytes implicit padding after `msg_namelen`,
/// 4 after `msg_flags`).
#[repr(C)]
struct Msghdr {
    msg_name: *mut u8,
    msg_namelen: u32,
    msg_iov: *mut Iovec,
    msg_iovlen: usize,
    msg_control: *mut u8,
    msg_controllen: usize,
    msg_flags: i32,
}

/// `struct mmsghdr` — one batch entry; the kernel writes the
/// per-message byte count into `msg_len`.
#[repr(C)]
struct Mmsghdr {
    msg_hdr: Msghdr,
    msg_len: u32,
}

impl Mmsghdr {
    fn zeroed() -> Self {
        // SAFETY: all-zero is a valid bit pattern for every
        // field (null pointers + zero lengths).
        unsafe { core::mem::zeroed() }
    }
}

/// Send up to 64 datagrams on a connected
/// non-blocking UDP socket in one syscall. Returns how many
/// were accepted (can be short on send-buffer pressure;
/// `WouldBlock` when zero fit).
pub fn send_batch(fd: RawFd, datagrams: &[&[u8]]) -> IoResult<usize> {
    const CAP: usize = 64;
    let n = datagrams.len().min(CAP);
    let mut iovs = [Iovec {
        iov_base: core::ptr::null_mut(),
        iov_len: 0,
    }; CAP];
    let mut hdrs: [Mmsghdr; CAP] = core::array::from_fn(|_| Mmsghdr::zeroed());
    for (i, d) in datagrams[..n].iter().enumerate() {
        iovs[i] = Iovec {
            iov_base: d.as_ptr() as *mut u8,
            iov_len: d.len(),
        };
        hdrs[i].msg_hdr.msg_iov = &mut iovs[i];
        hdrs[i].msg_hdr.msg_iovlen = 1;
    }
    // SAFETY: `hdrs[..n]` points at live iovecs over live
    // borrows for the duration of the call; vlen = n.
    let ret = unsafe { syscall4(nr::SENDMMSG, fd as usize, hdrs.as_mut_ptr() as usize, n, 0) };
    from_syscall_ret(ret).map(|v| v as usize)
}

/// Receive up to 64 datagrams on a connected
/// non-blocking UDP socket in one syscall. Per-datagram
/// lengths land in `lens`; returns how many arrived
/// (`WouldBlock` when none queued).
pub fn recv_batch(fd: RawFd, bufs: &mut [&mut [u8]], lens: &mut [usize]) -> IoResult<usize> {
    const CAP: usize = 64;
    let n = bufs.len().min(lens.len()).min(CAP);
    let mut iovs = [Iovec {
        iov_base: core::ptr::null_mut(),
        iov_len: 0,
    }; CAP];
    let mut hdrs: [Mmsghdr; CAP] = core::array::from_fn(|_| Mmsghdr::zeroed());
    for (i, b) in bufs[..n].iter_mut().enumerate() {
        iovs[i] = Iovec {
            iov_base: b.as_mut_ptr(),
            iov_len: b.len(),
        };
        hdrs[i].msg_hdr.msg_iov = &mut iovs[i];
        hdrs[i].msg_hdr.msg_iovlen = 1;
    }
    // SAFETY: as above; timeout = NULL (arg 5), the kernel
    // writes each datagram's byte count into `msg_len`.
    let ret = unsafe {
        syscall6(
            nr::RECVMMSG,
            fd as usize,
            hdrs.as_mut_ptr() as usize,
            n,
            0,
            0,
            0,
        )
    };
    let got = from_syscall_ret(ret)? as usize;
    for (i, l) in lens[..got.min(n)].iter_mut().enumerate() {
        *l = hdrs[i].msg_len as usize;
    }
    Ok(got)
}
