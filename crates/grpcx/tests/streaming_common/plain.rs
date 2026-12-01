//! The plain (batch) service next to the streaming one.

use grpcx::{Metadata, RpcError};

/// A plain (batch) service: answers with how many requests came,
/// or for `Big` with as many bytes as its request names.
pub const PLAIN: &str = "test.v1.Plain";

pub struct PlainSvc;

impl grpcx::Service for PlainSvc {
    fn name(&self) -> &str {
        PLAIN
    }

    fn dispatch(
        &self,
        _m: &str,
        _md: &Metadata,
        req: &[u8],
    ) -> Result<(Vec<u8>, Metadata), RpcError> {
        Ok((req.to_vec(), Metadata::default()))
    }

    fn dispatch_streaming(
        &self,
        m: &str,
        _md: &Metadata,
        requests: &[Vec<u8>],
    ) -> Result<(Vec<Vec<u8>>, Metadata), RpcError> {
        if m == "Big" {
            let n: usize = String::from_utf8_lossy(&requests[0]).parse().unwrap();
            return Ok((vec![vec![5u8; n]], Metadata::default()));
        }
        Ok((
            vec![requests.len().to_string().into_bytes()],
            Metadata::default(),
        ))
    }
}
