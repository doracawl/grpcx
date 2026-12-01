// Plain services on a windowed ws-mux link: the call's
// requests are collected under flow control, the service
// answers in one go, and the replies go out within credit.

use super::call::{OutEnd, Shared};
use super::handles;
use super::server::ConnCtx;
use crate::{Metadata, RpcError, Server, Status, StatusCode};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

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
) -> Arc<Shared> {
    let shared = Shared::new(Arc::clone(&cx.wake), false);
    let (tx, rx) = handles(&shared);
    let server = server.clone();
    let done = Arc::clone(&shared);
    cx.rt.spawn(async move {
        let end = run_batch(&server, &service, &method, &metadata, tx, rx).await;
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
) -> OutEnd {
    let mut requests: Vec<Vec<u8>> = Vec::new();
    loop {
        match rx.recv().await {
            Ok(Some(m)) => requests.push(m),
            Ok(None) => break,
            Err(e) => return OutEnd::Trailers(status_of(e), Metadata::default()),
        }
    }
    drop(rx);
    let Some(svc) = server.find_service(service) else {
        let s = Status {
            code: StatusCode::Unimplemented,
            message: "unknown service".to_string(),
        };
        return OutEnd::Trailers(s, Metadata::default());
    };
    match crate::dispatch_streaming_deadline(svc, method, metadata, &requests) {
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
