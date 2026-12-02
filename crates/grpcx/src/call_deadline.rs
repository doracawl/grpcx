use crate::{Metadata, RpcError};

/// The caller's per-call deadline, parsed once from the
/// request metadata's `grpc-timeout` (gRPC semantics:
/// counted from call start, connection establishment
/// included; no header = no deadline). Checked each drive
/// cycle by the blocking facades — expiry is a CALL
/// verdict (`Status(DEADLINE_EXCEEDED)`), never a link
/// verdict: the connection stays usable.
pub(crate) struct CallDeadline(Option<std::time::Instant>);

impl CallDeadline {
    pub(crate) fn from_metadata(meta: &Metadata) -> Self {
        CallDeadline(crate::grpc_timeout_of(meta).map(|d| std::time::Instant::now() + d))
    }

    pub(crate) fn check(&self) -> Result<(), RpcError> {
        match self.0 {
            Some(d) if std::time::Instant::now() >= d => Err(RpcError::Status(crate::Status {
                code: crate::StatusCode::DeadlineExceeded,
                message: alloc::string::String::from("deadline exceeded"),
            })),
            _ => Ok(()),
        }
    }
}
