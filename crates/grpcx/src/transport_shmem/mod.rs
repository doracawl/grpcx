//! `transport-shmem` — POSIX shared-memory + UDS
//! rendezvous transport for grpcx internal RPC v2.
//!
//! The rendezvous control plane:
//! - [`region::Region`] — POSIX shm region create / open / mmap.
//! - [`wake`] — wake fd pair: `eventfd(2)` on Linux,
//!   `pipe(2)` on the other Unixes.
//! - [`rendezvous`] — `accept_rendezvous` + `connect_rendezvous`
//!   exchange a [`RegionDescriptor`] over an open UDS
//!   stream, passing wake fds via `SCM_RIGHTS`.
//!
//! The SPSC ringbuf data plane layers on top.
//! v1 supports Linux + Darwin + FreeBSD; Windows is out
//! of scope.

pub mod connection;
pub mod region;
pub mod rendezvous;
pub mod ring;
pub mod server;
pub mod wake;

pub use connection::ShmemConnection;
pub use rendezvous::{RegionDescriptor, ServerSideRegion, accept_rendezvous, connect_rendezvous};
