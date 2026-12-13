//! Linux io_uring and ring mapping kernel ABI.

use super::{RawFd, from_syscall_ret, syscall3, syscall4, syscall6};
use crate::IoResult;

#[cfg(target_arch = "x86_64")]
const MMAP: usize = 9;
#[cfg(target_arch = "x86_64")]
const MUNMAP: usize = 11;
#[cfg(target_arch = "aarch64")]
const MMAP: usize = 222;
#[cfg(target_arch = "aarch64")]
const MUNMAP: usize = 215;
const IO_URING_SETUP: usize = 425;
const IO_URING_ENTER: usize = 426;
const IO_URING_REGISTER: usize = 427;

// ============================================================
// mmap / munmap constants — `asm-generic/mman-common.h` +
// `asm-generic/mman.h`. Same values on x86_64 and aarch64.
// ============================================================

pub(crate) const PROT_READ: i32 = 0x1;
pub(crate) const PROT_WRITE: i32 = 0x2;
pub(crate) const MAP_SHARED: i32 = 0x01;
pub(crate) const MAP_POPULATE: i32 = 0x8000;

// ============================================================
// io_uring constants — `linux/io_uring.h`.
// ============================================================

/// mmap offset selecting the submission-queue ring.
pub(crate) const IORING_OFF_SQ_RING: i64 = 0;
/// mmap offset selecting the completion-queue ring.
pub(crate) const IORING_OFF_CQ_RING: i64 = 0x8000000;
/// mmap offset selecting the SQE array.
pub(crate) const IORING_OFF_SQES: i64 = 0x10000000;

/// Kernel maps SQ and CQ rings in a single mmap when this feature bit
/// is set in `IoUringParams::features` (kernels >= 5.4).
pub(crate) const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;

/// `IoUringParams::flags` — kernel runs a polling thread that drains
/// the SQ ring without userspace having to `io_uring_enter` for every
/// submit. Requires CAP_SYS_NICE (< 5.11) / CAP_SYS_RESOURCE (>= 5.13)
/// or an unprivileged caller on kernels with the May-2021 relaxation.
pub(crate) const IORING_SETUP_SQPOLL: u32 = 1 << 1;
/// `IoUringParams::flags` — pin the SQPOLL thread to
/// `IoUringParams::sq_thread_cpu` (only meaningful with
/// `IORING_SETUP_SQPOLL`).
pub(crate) const IORING_SETUP_SQ_AFF: u32 = 1 << 2;

/// `io_uring_enter` flag: also reap completions, not just submit.
pub(crate) const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
/// `io_uring_enter` flag: wake the SQPOLL kernel thread if it has
/// gone to sleep waiting for new SQEs (only meaningful with
/// `IORING_SETUP_SQPOLL`).
pub(crate) const IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;

/// SQ ring `flags` field bit: the kernel SQPOLL thread is sleeping
/// and userspace must call `io_uring_enter(..., IORING_ENTER_SQ_WAKEUP)`
/// to nudge it. Polled with `Acquire` on every submit batch.
pub(crate) const IORING_SQ_NEED_WAKEUP: u32 = 1 << 0;

/// `io_uring_register` opcode: register an iovec buffer table.
pub(crate) const IORING_REGISTER_BUFFERS: u32 = 0;
/// `io_uring_register` opcode: unregister the iovec buffer table.
pub(crate) const IORING_UNREGISTER_BUFFERS: u32 = 1;
/// `io_uring_register` opcode: register a file descriptor table.
pub(crate) const IORING_REGISTER_FILES: u32 = 2;
/// `io_uring_register` opcode: unregister the file descriptor table.
pub(crate) const IORING_UNREGISTER_FILES: u32 = 3;

/// SQE `flags` bit: the fd field is an index into the registered file
/// table rather than a raw kernel file descriptor (`IOSQE_FIXED_FILE`).
pub(crate) const IOSQE_FIXED_FILE: u8 = 1 << 0;
/// SQE `flags` bit: link this SQE to the next one — the next does not
/// start until this completes successfully (`IOSQE_IO_LINK`).
pub(crate) const IOSQE_IO_LINK: u8 = 1 << 2;

/// `IoUringSqe::ioprio` bit for recv/recvmsg ops: enable multishot —
/// the kernel reposts completions for the same SQE until cancelled or
/// the socket errors. Kernels >= 5.19 for `RECVMSG_MULTISHOT`, >= 6.0
/// for plain `RECV_MULTISHOT`.
pub(crate) const IORING_RECV_MULTISHOT: u16 = 1 << 1;

/// io_uring opcode: no-op, used by smoke tests.
pub(crate) const IORING_OP_NOP: u8 = 0;
/// io_uring opcode: `read(fd, buf, len)` equivalent.
pub(crate) const IORING_OP_READ: u8 = 22;
/// io_uring opcode: `write(fd, buf, len)` equivalent.
pub(crate) const IORING_OP_WRITE: u8 = 23;
/// io_uring opcode: `send(fd, buf, len, flags)` equivalent.
pub(crate) const IORING_OP_SEND: u8 = 26;
/// io_uring opcode: `recv(fd, buf, len, flags)` equivalent. Pair with
/// `IORING_RECV_MULTISHOT` in `ioprio` for multishot mode.
pub(crate) const IORING_OP_RECV: u8 = 27;

// ============================================================
// io_uring kernel ABI structs — `linux/io_uring.h`.
//
// The handoff layer wraps the bare structs only — encoding SQEs and
// reaping CQEs lives in `sys::linux::io_uring`.
// ============================================================

/// Byte offsets into the SQ-ring mmap region for each control field.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct IoSqringOffsets {
    pub(crate) head: u32,
    pub(crate) tail: u32,
    pub(crate) ring_mask: u32,
    pub(crate) ring_entries: u32,
    pub(crate) flags: u32,
    pub(crate) dropped: u32,
    pub(crate) array: u32,
    pub(crate) resv1: u32,
    pub(crate) resv2: u64,
}

/// Byte offsets into the CQ-ring mmap region for each control field.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct IoCqringOffsets {
    pub(crate) head: u32,
    pub(crate) tail: u32,
    pub(crate) ring_mask: u32,
    pub(crate) ring_entries: u32,
    pub(crate) overflow: u32,
    pub(crate) cqes: u32,
    pub(crate) flags: u32,
    pub(crate) resv1: u32,
    pub(crate) resv2: u64,
}

/// Setup parameters passed in and out of `io_uring_setup`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct IoUringParams {
    pub(crate) sq_entries: u32,
    pub(crate) cq_entries: u32,
    pub(crate) flags: u32,
    pub(crate) sq_thread_cpu: u32,
    pub(crate) sq_thread_idle: u32,
    pub(crate) features: u32,
    pub(crate) wq_fd: u32,
    pub(crate) resv: [u32; 3],
    pub(crate) sq_off: IoSqringOffsets,
    pub(crate) cq_off: IoCqringOffsets,
}

/// Completion-queue entry — 16 bytes, the default ring CQE layout.
///
/// The kernel writes a CQE for each completed SQE; `user_data`
/// echoes the SQE's `user_data` so the caller can route the result.
/// `res` is the syscall-style return: non-negative on success
/// (bytes / handle / etc.), negative `-errno` on failure.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct IoUringCqe {
    pub(crate) user_data: u64,
    pub(crate) res: i32,
    pub(crate) flags: u32,
}

/// Submission-queue entry — 64 bytes, the default ring SQE layout.
///
/// Fields cover the union'd view in `linux/io_uring.h`: the kernel
/// reinterprets some slots based on `opcode`, but the bytes are
/// always at the same offsets. Builders in `io_uring::sqe` fill the
/// relevant fields per opcode; uninvolved fields stay zero.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct IoUringSqe {
    pub(crate) opcode: u8,
    pub(crate) flags: u8,
    pub(crate) ioprio: u16,
    pub(crate) fd: i32,
    /// Union: `off` / `addr2` / `cmd_op+pad1` per opcode.
    pub(crate) off: u64,
    /// Union: `addr` / `splice_off_in` / `level+optname` per opcode.
    pub(crate) addr: u64,
    pub(crate) len: u32,
    /// Union: `rw_flags` / `poll_events` / `*_flags` per opcode.
    pub(crate) op_flags: u32,
    pub(crate) user_data: u64,
    /// Union: `buf_index` / `buf_group` per opcode.
    pub(crate) buf_index: u16,
    pub(crate) personality: u16,
    /// Union: `splice_fd_in` / `file_index` / `optlen` per opcode.
    pub(crate) splice_fd_in: i32,
    /// Union: `addr3` / `optval` / `cmd[0]` per opcode.
    pub(crate) addr3: u64,
    pub(crate) _pad2: u64,
}

// Compile-time guards against kernel-ABI drift. Sizes are fixed by
// `linux/io_uring.h`; if the Rust layout ever deviates the build
// fails immediately rather than corrupting kernel state at runtime.
const _: () = assert!(core::mem::size_of::<IoSqringOffsets>() == 40);
const _: () = assert!(core::mem::size_of::<IoCqringOffsets>() == 40);
const _: () = assert!(core::mem::size_of::<IoUringParams>() == 120);
const _: () = assert!(core::mem::size_of::<IoUringSqe>() == 64);
const _: () = assert!(core::mem::size_of::<IoUringCqe>() == 16);

// ============================================================
// io_uring + mmap raw wrappers.
// ============================================================

/// `io_uring_setup(entries, params)` — create a ring, fill `params`.
///
/// `entries` is rounded up to a power of two by the kernel. On
/// success returns the ring fd; on `ENOSYS` / `EINVAL` (kernels
/// < 5.1, or unsupported flags) the error surfaces with the raw
/// errno preserved.
pub(crate) fn io_uring_setup(entries: u32, params: &mut IoUringParams) -> IoResult<RawFd> {
    // SAFETY: `params` is a valid mutable reference for the syscall
    // duration. The kernel reads + writes the struct; no pointer is
    // retained beyond the call.
    let ret = unsafe {
        syscall3(
            IO_URING_SETUP,
            entries as usize,
            core::ptr::from_mut::<IoUringParams>(params) as usize,
            0,
        )
    };
    from_syscall_ret(ret).map(|r| r as RawFd)
}

/// `io_uring_enter(fd, to_submit, min_complete, flags, NULL, 0)`.
///
/// Submits up to `to_submit` SQEs and (when `IORING_ENTER_GETEVENTS`
/// is set) blocks until at least `min_complete` CQEs are available.
/// Returns the number of SQEs actually consumed by the kernel.
pub(crate) fn io_uring_enter(
    fd: RawFd,
    to_submit: u32,
    min_complete: u32,
    flags: u32,
) -> IoResult<i32> {
    // SAFETY: sigset pointer is NULL, sigsetsize is 0.
    let ret = unsafe {
        syscall6(
            IO_URING_ENTER,
            fd as usize,
            to_submit as usize,
            min_complete as usize,
            flags as usize,
            0,
            0,
        )
    };
    from_syscall_ret(ret).map(|n| n as i32)
}

/// `io_uring_register(fd, opcode, arg, nr_args)`.
///
/// Generic kernel hook for ring-scoped table registration: buffer
/// vectors (`IORING_REGISTER_BUFFERS`), file tables
/// (`IORING_REGISTER_FILES`), and their unregister counterparts.
///
/// `arg` is a kernel-typed pointer (`*const iovec` for `BUFFERS`,
/// `*const RawFd` for `FILES`); `nr_args` is the entry count. Callers
/// must keep the pointed-to memory live for the syscall duration.
///
/// # Safety
///
/// `arg` must satisfy the opcode-specific kernel ABI: either a valid
/// pointer to `nr_args` entries of the right type, or NULL (with
/// `nr_args = 0`) for the unregister opcodes. The kernel does not
/// retain the pointer after the call returns.
pub(crate) unsafe fn io_uring_register(
    fd: RawFd,
    opcode: u32,
    arg: usize,
    nr_args: u32,
) -> IoResult<i32> {
    // SAFETY: contract delegated to the caller (per the opcode's kernel
    // ABI). The kernel reads `arg` only during the syscall.
    let ret = unsafe {
        syscall4(
            IO_URING_REGISTER,
            fd as usize,
            opcode as usize,
            arg,
            nr_args as usize,
        )
    };
    from_syscall_ret(ret).map(|n| n as i32)
}

/// Kernel `iovec` struct — `(base, len)` pair used by
/// `IORING_REGISTER_BUFFERS` and the scatter-gather syscalls.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct IoVec {
    pub(crate) iov_base: *mut u8,
    pub(crate) iov_len: usize,
}

// SAFETY: `IoVec` is a plain `repr(C)` POD with no Drop; the raw
// pointer is opaque kernel input, no thread-shared mutability.
unsafe impl Send for IoVec {}

/// `mmap(addr, len, prot, flags, fd, offset)`.
///
/// Returns the mapped base address on success; a Linux user-space
/// address always fits in positive `isize`, so the errno-range check
/// in [`from_syscall_ret`] is sound here.
pub(crate) fn mmap(
    addr: usize,
    len: usize,
    prot: i32,
    flags: i32,
    fd: RawFd,
    offset: i64,
) -> IoResult<*mut u8> {
    // SAFETY: all arguments are scalars; no userspace pointer is
    // dereferenced by mmap itself. Caller owns the resulting region.
    let ret = unsafe {
        syscall6(
            MMAP,
            addr,
            len,
            prot as usize,
            flags as usize,
            fd as usize,
            offset as usize,
        )
    };
    from_syscall_ret(ret).map(|p| p as *mut u8)
}

/// `munmap(addr, len)`.
pub(crate) fn munmap(addr: *mut u8, len: usize) -> IoResult<()> {
    // SAFETY: scalar arguments; the kernel verifies the range. Caller
    // promises `addr`/`len` cover a region they previously mapped.
    let ret = unsafe { syscall3(MUNMAP, addr as usize, len, 0) };
    from_syscall_ret(ret).map(|_| ())
}
