// The connected channel (D5 — the tonic-shaped bootstrap): a
// channel bundled with its transport.

use super::{
    DatagramTransport, call_bidi, call_client_streaming, call_server_streaming, call_unary,
};
use crate::{Metadata, Method, RpcError};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// A [`Channel`](crate::Channel) bundled with its
/// transport — the tonic-habit client handle. Generated
/// client fns take `&mut ConnectedChannel`; the blocking
/// drive happens inside.
pub struct ConnectedChannel {
    pub(crate) channel: crate::Channel,
    pub(crate) transport: Box<dyn DatagramTransport>,
}

impl ConnectedChannel {
    /// Bundle an existing sans-IO channel with any
    /// transport (in-memory pairs in tests, sockets in
    /// production).
    pub fn new(channel: crate::Channel, transport: Box<dyn DatagramTransport>) -> Self {
        ConnectedChannel { channel, transport }
    }

    /// The underlying sans-IO channel — for per-channel
    /// tuning ([`Channel::set_link_liveness`](crate::Channel::set_link_liveness),
    /// [`Channel::set_datagram_budget`](crate::Channel::set_datagram_budget)).
    pub fn channel_mut(&mut self) -> &mut crate::Channel {
        &mut self.channel
    }

    /// Unary RPC, blocking.
    pub fn call_unary(
        &mut self,
        method: &Method,
        metadata: &Metadata,
        request: &[u8],
    ) -> Result<(Vec<u8>, Metadata), RpcError> {
        call_unary(
            &mut self.channel,
            self.transport.as_mut(),
            method,
            metadata,
            request,
        )
    }

    /// Server-streaming RPC, blocking.
    pub fn call_server_streaming(
        &mut self,
        method: &Method,
        metadata: &Metadata,
        request: &[u8],
    ) -> Result<(Vec<Vec<u8>>, Metadata), RpcError> {
        call_server_streaming(
            &mut self.channel,
            self.transport.as_mut(),
            method,
            metadata,
            request,
        )
    }

    /// Client-streaming RPC, blocking.
    pub fn call_client_streaming(
        &mut self,
        method: &Method,
        metadata: &Metadata,
        requests: &[&[u8]],
    ) -> Result<(Vec<u8>, Metadata), RpcError> {
        call_client_streaming(
            &mut self.channel,
            self.transport.as_mut(),
            method,
            metadata,
            requests,
        )
    }

    /// Bidirectional-streaming RPC, blocking batch shape.
    pub fn call_bidi(
        &mut self,
        method: &Method,
        metadata: &Metadata,
        requests: &[&[u8]],
    ) -> Result<(Vec<Vec<u8>>, Metadata), RpcError> {
        call_bidi(
            &mut self.channel,
            self.transport.as_mut(),
            method,
            metadata,
            requests,
        )
    }
}

impl crate::RpcChannel for ConnectedChannel {
    fn call_unary(
        &mut self,
        method: &Method,
        metadata: &Metadata,
        request: &[u8],
    ) -> Result<(Vec<u8>, Metadata), RpcError> {
        ConnectedChannel::call_unary(self, method, metadata, request)
    }

    fn call_server_streaming(
        &mut self,
        method: &Method,
        metadata: &Metadata,
        request: &[u8],
    ) -> Result<(Vec<Vec<u8>>, Metadata), RpcError> {
        ConnectedChannel::call_server_streaming(self, method, metadata, request)
    }

    fn call_client_streaming(
        &mut self,
        method: &Method,
        metadata: &Metadata,
        requests: &[&[u8]],
    ) -> Result<(Vec<u8>, Metadata), RpcError> {
        ConnectedChannel::call_client_streaming(self, method, metadata, requests)
    }

    fn call_bidi(
        &mut self,
        method: &Method,
        metadata: &Metadata,
        requests: &[&[u8]],
    ) -> Result<(Vec<Vec<u8>>, Metadata), RpcError> {
        ConnectedChannel::call_bidi(self, method, metadata, requests)
    }
}
