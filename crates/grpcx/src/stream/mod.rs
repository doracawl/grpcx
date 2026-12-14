// Message-by-message streaming calls with backpressure.
//
// A call is a pair of handles: `StreamTx` sends messages and
// waits while the call's queue is full; `StreamRx` yields
// messages as they arrive. The connection loop moves bytes
// between the handles and the wire only as far as the peer's
// flow control allows (QUIC stream credit on h3 and
// WebTransport, per-stream windows on ws-mux), so a peer that
// stops reading stops the sender within one window and nothing
// grows. Servers register a `StreamingService` whose handler
// runs as a task per call; clients open calls on a
// `StreamChannel`.

#[cfg(feature = "transport-ws-mux")]
pub(crate) mod batch;
pub(crate) mod call;
mod client;
#[cfg(feature = "transport-h3")]
pub(crate) mod h3;
#[cfg(feature = "transport-h3")]
mod h3_client;
#[cfg(any(feature = "transport-ws-mux", feature = "transport-wt"))]
pub(crate) mod mux;
#[cfg(feature = "transport-ws-mux")]
pub(crate) mod mux_calls;
mod server;
#[cfg(feature = "transport-ws-mux")]
mod ws_client;
#[cfg(feature = "transport-wt")]
pub(crate) mod wt;
#[cfg(feature = "transport-wt")]
mod wt_client;

use crate::{Metadata, RpcError, Status};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use call::Shared;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::Poll;

#[cfg(feature = "transport-ws-mux")]
pub(crate) use batch::start_batch_call;
pub use client::{Liveness, StreamChannel};
pub(crate) use server::{ConnCtx, start_server_call};

/// What a streaming handler returns: the trailing metadata of
/// an OK reply, or the status to fail the call with.
pub type CallFuture = Pin<Box<dyn Future<Output = Result<Metadata, Status>> + Send + 'static>>;

/// Largest message a streaming call takes unless its service sets
/// its own with [`StreamingService::max_message`].
pub const DEFAULT_MAX_MESSAGE: usize = call::MAX_MESSAGE;

/// Where a server call came from, as its connection saw it. The
/// header values are the client's own words: a service trusts
/// `forwarded_for` only from a proxy it runs (a peer address it
/// knows). Built by the server; outside the crate start from
/// `Peer::default()` and set the fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Peer {
    /// The remote address of the TCP connection or QUIC path.
    pub addr: Option<std::net::SocketAddr>,
    /// `Origin` of the WebSocket upgrade or WebTransport CONNECT.
    pub origin: Option<alloc::string::String>,
    /// `X-Forwarded-For` of the WebSocket upgrade. Repeated header
    /// lines are joined with `, ` in the order they came, so the
    /// entry the nearest proxy added is the last one.
    pub forwarded_for: Option<alloc::string::String>,
}

/// A service whose calls stream both ways while they run.
/// Register with
/// [`Server::register_streaming`](crate::Server::register_streaming);
/// a streaming service answers before a plain [`Service`](crate::Service)
/// of the same name.
pub trait StreamingService: Send + Sync {
    /// Fully-qualified service name, e.g. `"chat.v1.Chat"`.
    fn name(&self) -> &str;

    /// Start one call of `method`. The returned future runs as
    /// its own task; it reads requests from `rx`, sends replies
    /// on `tx`, and its output ends the call.
    fn call(&self, method: &str, metadata: &Metadata, tx: StreamTx, rx: StreamRx) -> CallFuture;

    /// [`call`](Self::call), told where the call came from. The
    /// server starts every call through this; the default ignores
    /// `peer`.
    fn call_from(
        &self,
        method: &str,
        metadata: &Metadata,
        peer: &Peer,
        tx: StreamTx,
        rx: StreamRx,
    ) -> CallFuture {
        let _ = peer;
        self.call(method, metadata, tx, rx)
    }

    /// Largest message a call of this service takes. A message
    /// whose header declares more fails the call before its body
    /// is buffered; on a ws-mux connection that serves only
    /// streaming services, the largest of their caps also bounds
    /// one WebSocket message.
    fn max_message(&self) -> usize {
        DEFAULT_MAX_MESSAGE
    }
}

/// Sending half of a streaming call.
pub struct StreamTx {
    pub(crate) shared: Arc<Shared>,
}

impl StreamTx {
    /// Queue one message. Waits while the call already holds
    /// its share of unsent bytes, so a peer that stops reading
    /// holds the sender here.
    ///
    /// # Errors
    /// The call failed, ended, or was closed for sending.
    pub async fn send(&self, msg: &[u8]) -> Result<(), RpcError> {
        poll_fn(|cx| {
            let mut st = self.shared.lock();
            if let Some(e) = st.failed() {
                return Poll::Ready(Err(e.clone()));
            }
            if st.out_end().is_some() {
                return Poll::Ready(Err(RpcError::Transport("stream: send after close")));
            }
            match st.push_out(msg) {
                Some(was_empty) => {
                    drop(st);
                    if was_empty {
                        self.shared.wake_conn();
                    }
                    Poll::Ready(Ok(()))
                }
                None => {
                    st.set_tx_waker(cx.waker());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// [`send`](Self::send) from a thread outside any runtime.
    pub fn blocking_send(&self, msg: &[u8]) -> Result<(), RpcError> {
        grpcx_rt::block_on(self.send(msg))
    }

    /// End the request direction (clients). Dropping the handle
    /// does the same. A server's reply ends when its handler
    /// returns; there this does nothing.
    pub fn close(&self) {
        if self.shared.client {
            self.shared.close_send();
        }
    }
}

impl Drop for StreamTx {
    fn drop(&mut self) {
        self.shared.tx_dropped();
    }
}

/// Receiving half of a streaming call.
pub struct StreamRx {
    pub(crate) shared: Arc<Shared>,
}

impl StreamRx {
    /// The next message; `Ok(None)` once the peer ended its
    /// direction with an OK status.
    ///
    /// # Errors
    /// [`RpcError::Status`] for a non-OK status, or the
    /// transport failure that ended the call.
    pub async fn recv(&self) -> Result<Option<Vec<u8>>, RpcError> {
        poll_fn(|cx| {
            let mut st = self.shared.lock();
            if let Some(m) = st.pop_message() {
                let wake = st.conn_wants_wake();
                drop(st);
                if wake {
                    self.shared.wake_conn();
                }
                return Poll::Ready(m.map(Some));
            }
            if let Some(end) = st.in_end() {
                return Poll::Ready(match end {
                    Ok(_) if !st.unread_is_empty() => {
                        Err(RpcError::Codec("truncated message at stream end"))
                    }
                    Ok(_) => Ok(None),
                    Err(s) => Err(RpcError::Status(s.clone())),
                });
            }
            if let Some(e) = st.failed() {
                return Poll::Ready(Err(e.clone()));
            }
            st.set_rx_waker(cx.waker());
            Poll::Pending
        })
        .await
    }

    /// Resolves once the peer ended its direction or the call
    /// failed, without taking a message: a handler that holds off
    /// reading still learns at once that its peer left. Shares
    /// the receive wake-up with [`recv`](Self::recv), so do not
    /// wait on both at once.
    pub async fn closed(&self) {
        poll_fn(|cx| {
            let mut st = self.shared.lock();
            if st.in_end().is_some() || st.failed().is_some() {
                return Poll::Ready(());
            }
            st.set_rx_waker(cx.waker());
            Poll::Pending
        })
        .await;
    }

    /// [`recv`](Self::recv) from a thread outside any runtime.
    pub fn blocking_recv(&self) -> Result<Option<Vec<u8>>, RpcError> {
        grpcx_rt::block_on(self.recv())
    }

    /// Bytes received on this stream so far, message framing
    /// included, whether or not they were read yet. It grows while
    /// a large message is still arriving, so a caller can tell a
    /// slow peer from a silent one.
    pub fn received(&self) -> u64 {
        self.shared.in_total()
    }

    /// The peer's leading metadata, once it arrived (a client's
    /// view of the response headers).
    pub fn headers(&self) -> Option<Metadata> {
        self.shared.lock().leading().cloned()
    }

    /// The trailing metadata of an OK end, once
    /// [`recv`](Self::recv) returned `Ok(None)`.
    pub fn trailers(&self) -> Option<Metadata> {
        match self.shared.lock().in_end() {
            Some(Ok(t)) => Some(t.clone()),
            _ => None,
        }
    }
}

impl Drop for StreamRx {
    fn drop(&mut self) {
        self.shared.rx_dropped();
    }
}

/// The two handles of a new call.
pub(crate) fn handles(shared: &Arc<Shared>) -> (StreamTx, StreamRx) {
    (
        StreamTx {
            shared: Arc::clone(shared),
        },
        StreamRx {
            shared: Arc::clone(shared),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use grpcx_rt::Notify;

    #[test]
    fn received_counts_bytes_before_a_message_is_whole() {
        let shared = Shared::new(Arc::new(Notify::new()), true);
        let (_tx, rx) = handles(&shared);
        assert_eq!(rx.received(), 0);
        let mut head = vec![0u8];
        head.extend_from_slice(&10u32.to_be_bytes());
        let fill = |part: &[u8]| {
            shared
                .fill_in(|buf| {
                    buf.extend_from_slice(part);
                    part.len()
                })
                .unwrap()
        };
        fill(&head);
        fill(&[1, 2, 3]);
        assert_eq!(rx.received(), 8);
        assert!(shared.lock().pop_message().is_none());
        fill(&[4; 7]);
        assert_eq!(rx.received(), 15);
        assert_eq!(shared.lock().pop_message().unwrap().unwrap().len(), 10);
        assert_eq!(rx.received(), 15);
    }
}
