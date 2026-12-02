// Plain services on a windowed ws-mux link: the call's
// requests are collected under flow control, the service
// answers in one go, and the replies go out within credit.

use super::call::{MAX_MESSAGE, OutEnd, Shared};
use super::handles;
use super::mux_calls::LINK_BUDGET;
use super::server::ConnCtx;
use crate::{Metadata, RpcError, Server, Status, StatusCode};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Request bytes one plain call may collect.
pub(crate) const BATCH_CAP: usize = MAX_MESSAGE;

fn exhausted() -> OutEnd {
    let s = Status {
        code: StatusCode::ResourceExhausted,
        message: "requests exceed the size limit".to_string(),
    };
    OutEnd::Trailers(s, Metadata::default())
}

/// Request bytes a call holds, counted into its link's budget.
struct Held {
    budget: Arc<AtomicUsize>,
    bytes: usize,
}

impl Held {
    /// Count `n` more bytes; `false` past the call's or the link's cap.
    fn add(&mut self, n: usize) -> bool {
        self.bytes += n;
        let link = self.budget.fetch_add(n, Ordering::Relaxed) + n;
        self.bytes <= BATCH_CAP && link <= LINK_BUDGET
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.budget.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

fn status_of(e: RpcError) -> Status {
    match e {
        RpcError::Status(s) => s,
        _ => Status {
            code: StatusCode::Cancelled,
            message: "stream ended".to_string(),
        },
    }
}

/// Start a plain [`Service`](crate::Service) call as a task.
pub(crate) fn start_batch_call(
    server: &Server,
    cx: &ConnCtx,
    service: String,
    method: String,
    metadata: Metadata,
    budget: Arc<AtomicUsize>,
) -> Arc<Shared> {
    let shared = Shared::new(Arc::clone(&cx.wake), false);
    let (tx, rx) = handles(&shared);
    let server = server.clone();
    let done = Arc::clone(&shared);
    cx.rt.spawn(async move {
        let held = Held { budget, bytes: 0 };
        let end = run_batch(&server, &service, &method, &metadata, tx, rx, held).await;
        done.finish_reply(end);
    });
    shared
}

async fn run_batch(
    server: &Server,
    service: &str,
    method: &str,
    metadata: &Metadata,
    tx: super::StreamTx,
    rx: super::StreamRx,
    mut held: Held,
) -> OutEnd {
    // a call for no service is answered before any request is
    // collected for it
    let Some(svc) = server.find_service(service) else {
        let s = Status {
            code: StatusCode::Unimplemented,
            message: "unknown service".to_string(),
        };
        return OutEnd::Trailers(s, Metadata::default());
    };
    let mut requests: Vec<Vec<u8>> = Vec::new();
    loop {
        match rx.recv().await {
            Ok(Some(m)) if !held.add(m.len()) => return exhausted(),
            Ok(Some(m)) => requests.push(m),
            Ok(None) => break,
            Err(e) => return OutEnd::Trailers(status_of(e), Metadata::default()),
        }
    }
    drop(rx);
    let answer = crate::dispatch_streaming_deadline(svc, method, metadata, &requests);
    drop((requests, held));
    match answer {
        Ok((responses, trailing)) => {
            for r in responses {
                if let Err(e) = tx.send(&r).await {
                    return OutEnd::Trailers(status_of(e), Metadata::default());
                }
            }
            OutEnd::Trailers(Status::default(), trailing)
        }
        Err(e) => {
            let s = match e {
                RpcError::Status(s) => s,
                _ => Status {
                    code: StatusCode::Internal,
                    message: "service failure".to_string(),
                },
            };
            OutEnd::Trailers(s, Metadata::default())
        }
    }
}
