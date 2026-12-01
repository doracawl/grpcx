//! The end of a TLS connection: sending and seeing `close_notify`.

use super::super::TlsConnection;
use alloc::vec::Vec;

impl TlsConnection {
    /// The `close_notify` alert (RFC 8446 §6.1) as wire bytes: the
    /// peer then knows the data before it is complete, and nothing
    /// more is sent on this connection.
    pub fn close_notify(&mut self) -> Vec<u8> {
        self.inner.with_conn_mut(|conn| conn.send_close_notify());
        self.inner.take_wire_bytes()
    }

    /// The peer's `close_notify` arrived among the bytes decrypted
    /// so far: what it sent before is complete.
    pub fn peer_closed(&mut self) -> bool {
        self.inner.with_conn_mut(|conn| {
            conn.process_new_packets()
                .is_ok_and(|state| state.peer_has_closed())
        })
    }
}
