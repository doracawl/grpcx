// Client side: a connection owned by a driver thread, and the
// calls opened on it.

use super::call::Shared;
use super::{StreamRx, StreamTx, handles};
use crate::{Metadata, Method, RpcError, encode_request_headers};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;
use grpcx_rt::Notify;
use std::sync::Mutex;

/// Link-liveness settings for a [`StreamChannel`]: probe a quiet
/// link every `keepalive`, declare it dead after `idle_timeout`
/// without inbound traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Liveness {
    /// Quiet time before a probe.
    pub keepalive: Duration,
    /// Quiet time after which the link is dead.
    pub idle_timeout: Duration,
}

impl Liveness {
    /// No probes and no idle death: an idle link costs no wakeups.
    pub const OFF: Liveness = Liveness {
        keepalive: Duration::MAX,
        idle_timeout: Duration::MAX,
    };
}

/// A call waiting for the driver to open it.
pub(crate) struct Open {
    pub(crate) headers: Metadata,
    pub(crate) shared: Arc<Shared>,
}

/// What the application and the driver share.
pub(crate) struct Link {
    pub(crate) wake: Arc<Notify>,
    opens: Mutex<Vec<Open>>,
    dead: Mutex<Option<RpcError>>,
    pub(crate) ready: AtomicBool,
    pub(crate) stop: AtomicBool,
    pub(crate) wakeups: AtomicU64,
}

impl Link {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Link {
            wake: Arc::new(Notify::new()),
            opens: Mutex::new(Vec::new()),
            dead: Mutex::new(None),
            ready: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            wakeups: AtomicU64::new(0),
        })
    }

    pub(crate) fn take_opens(&self) -> Vec<Open> {
        core::mem::take(&mut *self.opens.lock().expect("opens"))
    }

    /// The driver ended: fail what waits to open, refuse new calls.
    pub(crate) fn die(&self, err: RpcError) {
        *self.dead.lock().expect("dead") = Some(err.clone());
        for o in self.take_opens() {
            o.shared.fail(err.clone());
        }
    }
}

/// A client connection for streaming calls. A driver thread
/// owns the socket and parks between events; calls are opened
/// with [`open`](Self::open) and driven through their
/// [`StreamTx`] / [`StreamRx`] from any thread or task.
pub struct StreamChannel {
    pub(crate) link: Arc<Link>,
    pub(crate) authority: String,
    pub(crate) driver: Option<std::thread::JoinHandle<()>>,
}

impl StreamChannel {
    /// Open a call of `method`. Requests go out as they are sent;
    /// a server-streaming call sends one message and closes, a
    /// client-streaming call reads one reply after closing.
    ///
    /// # Errors
    /// The connection has failed or was closed.
    pub fn open(
        &self,
        method: &Method,
        metadata: &Metadata,
    ) -> Result<(StreamTx, StreamRx), RpcError> {
        if let Some(e) = self.link.dead.lock().expect("dead").clone() {
            return Err(e);
        }
        let headers =
            encode_request_headers(&method.service, &method.method, &self.authority, metadata);
        let shared = Shared::new(Arc::clone(&self.link.wake), true);
        let h = handles(&shared);
        self.link
            .opens
            .lock()
            .expect("opens")
            .push(Open { headers, shared });
        self.link.wake.notify();
        Ok(h)
    }

    /// `true` once the handshake completed.
    pub fn is_ready(&self) -> bool {
        self.link.ready.load(Ordering::Acquire)
    }

    /// Times the driver woke from a park (for idle checks).
    pub fn wakeups(&self) -> u64 {
        self.link.wakeups.load(Ordering::Relaxed)
    }

    /// The error the connection ended with, if it did.
    pub fn error(&self) -> Option<RpcError> {
        self.link.dead.lock().expect("dead").clone()
    }

    pub(crate) fn spawn(
        authority: &str,
        name: &str,
        run: impl FnOnce(Arc<Link>) + Send + 'static,
    ) -> Result<Self, RpcError> {
        let link = Link::new();
        let l2 = Arc::clone(&link);
        let driver = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || run(l2))
            .map_err(|_| RpcError::Transport("stream: driver thread failed"))?;
        Ok(StreamChannel {
            link,
            authority: authority.into(),
            driver: Some(driver),
        })
    }
}

impl Drop for StreamChannel {
    fn drop(&mut self) {
        self.link.stop.store(true, Ordering::Release);
        self.link.wake.notify();
        if let Some(d) = self.driver.take() {
            let _ = d.join();
        }
    }
}
