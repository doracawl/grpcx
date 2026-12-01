// Server side: start a call's handler as a task on the serve
// loop's runtime.

use super::call::{OutEnd, Shared};
use super::handles;
use crate::{Metadata, Server, Status};
use alloc::sync::Arc;
use grpcx_rt::{Notify, RtHandle};

/// What a connection loop lends its calls: the runtime their
/// handlers run on and the signal that wakes the loop.
#[derive(Clone)]
pub(crate) struct ConnCtx {
    pub(crate) rt: RtHandle,
    pub(crate) wake: Arc<Notify>,
}

/// Start a call of the streaming service named `service`;
/// `None` when no streaming service has that name.
pub(crate) fn start_server_call(
    server: &Server,
    cx: &ConnCtx,
    service: &str,
    method: &str,
    metadata: &Metadata,
) -> Option<Arc<Shared>> {
    let svc = server.find_streaming(service)?;
    let shared = Shared::new(Arc::clone(&cx.wake), false);
    let (tx, rx) = handles(&shared);
    let fut = svc.call(method, metadata, tx, rx);
    let done = Arc::clone(&shared);
    cx.rt.spawn(async move {
        let end = match fut.await {
            Ok(trailing) => OutEnd::Trailers(Status::default(), trailing),
            Err(s) => OutEnd::Trailers(s, Metadata::default()),
        };
        done.finish_reply(end);
    });
    Some(shared)
}
