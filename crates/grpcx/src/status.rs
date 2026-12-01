// gRPC status: the code and message carried in trailers.

use alloc::string::String;

/// gRPC RPC status — a `(code, human-readable message)`
/// pair carried in response trailers.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Status {
    /// The numeric status code per the gRPC spec.
    pub code: StatusCode,
    /// Optional human-readable status message.
    pub message: String,
}

/// gRPC standard status codes (numeric values match the
/// spec; see `SPEC.md` for the table).
///
/// Repr-default so the discriminant equals the spec
/// number (`Ok = 0`, `Cancelled = 1`, …,
/// `Unauthenticated = 16`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum StatusCode {
    /// `0` — no error.
    #[default]
    Ok = 0,
    /// `1` — the operation was cancelled.
    Cancelled = 1,
    /// `2` — unknown error.
    Unknown = 2,
    /// `3` — caller specified an invalid argument.
    InvalidArgument = 3,
    /// `4` — deadline expired before the operation
    /// completed.
    DeadlineExceeded = 4,
    /// `5` — requested entity not found.
    NotFound = 5,
    /// `6` — entity that a client attempted to create
    /// already exists.
    AlreadyExists = 6,
    /// `7` — caller does not have permission.
    PermissionDenied = 7,
    /// `8` — a resource has been exhausted (quota, etc.).
    ResourceExhausted = 8,
    /// `9` — operation rejected because the system is not
    /// in a state required for the operation's execution.
    FailedPrecondition = 9,
    /// `10` — operation aborted (typically due to a
    /// concurrency issue).
    Aborted = 10,
    /// `11` — operation attempted past the valid range.
    OutOfRange = 11,
    /// `12` — operation is not implemented or supported.
    Unimplemented = 12,
    /// `13` — internal errors.
    Internal = 13,
    /// `14` — service unavailable.
    Unavailable = 14,
    /// `15` — unrecoverable data loss or corruption.
    DataLoss = 15,
    /// `16` — request lacks valid authentication
    /// credentials.
    Unauthenticated = 16,
}

impl StatusCode {
    /// Map a numeric `grpc-status` value back to the
    /// enum. Returns `None` outside `0..=16` (the gRPC
    /// spec reserves nothing else; unknown codes are a
    /// peer bug surfaced as a codec error by
    /// [`parse_trailers`](crate::parse_trailers)).
    pub fn from_i32(n: i32) -> Option<Self> {
        Some(match n {
            0 => StatusCode::Ok,
            1 => StatusCode::Cancelled,
            2 => StatusCode::Unknown,
            3 => StatusCode::InvalidArgument,
            4 => StatusCode::DeadlineExceeded,
            5 => StatusCode::NotFound,
            6 => StatusCode::AlreadyExists,
            7 => StatusCode::PermissionDenied,
            8 => StatusCode::ResourceExhausted,
            9 => StatusCode::FailedPrecondition,
            10 => StatusCode::Aborted,
            11 => StatusCode::OutOfRange,
            12 => StatusCode::Unimplemented,
            13 => StatusCode::Internal,
            14 => StatusCode::Unavailable,
            15 => StatusCode::DataLoss,
            16 => StatusCode::Unauthenticated,
            _ => return None,
        })
    }
}
