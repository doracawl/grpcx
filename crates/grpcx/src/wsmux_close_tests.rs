// How a ws-mux server connection closes a link, and how long it
// waits meanwhile.

use super::tests::unwindowed;
use crate::Server;
use crate::transport_common::TcpServeConn;
use alloc::vec::Vec;
use core::time::Duration;

/// The close frame among the server's output, as its code.
fn close_code(out: &[Vec<u8>]) -> Option<u16> {
    out.iter().find_map(|o| {
        let (f, _) = grpcx_ws::decode_frame(o).ok()?;
        if f.opcode != grpcx_ws::Opcode::Close {
            return None;
        }
        let (code, _) = grpcx_ws::decode_close_payload(&f.payload).ok()?;
        code.map(|c| c.to_u16())
    })
}

/// A WS frame header declaring more than any call accepts closes
/// the link with 1009 before its payload is buffered.
#[test]
fn an_oversized_ws_frame_closes_the_link() {
    let mut conn = unwindowed();
    // FIN + binary, masked, 64-bit length of 64 MiB, mask key
    let mut head = alloc::vec![0x82u8, 0xFF];
    head.extend_from_slice(&(64u64 << 20).to_be_bytes());
    head.extend_from_slice(&[1, 2, 3, 4]);
    let out = conn.pump(Some(&head)).unwrap();
    assert_eq!(close_code(&out), Some(1009));
    // after the Close the peer's bytes are dropped and nothing
    // more is sent or dispatched
    assert!(conn.closing());
    assert!(conn.pump(Some(&[0u8; 4096])).unwrap().is_empty());
    assert_eq!(conn.dispatch(&Server::new()).unwrap(), 0);
    assert!(conn.pump(None).unwrap().is_empty());
}

/// Continuation frames that together pass the limit close the link
/// too, each of them small enough on its own.
#[test]
fn an_oversized_fragmented_message_closes_the_link() {
    let mut conn = unwindowed();
    let piece = alloc::vec![0u8; 1 << 20];
    let mut out = Vec::new();
    for i in 0..8 {
        let mut wire = Vec::new();
        grpcx_ws::encode_frame(
            &grpcx_ws::Frame {
                fin: false,
                opcode: if i == 0 {
                    grpcx_ws::Opcode::Binary
                } else {
                    grpcx_ws::Opcode::Continuation
                },
                mask: Some([1, 2, 3, 4]),
                payload: piece.clone(),
                ..grpcx_ws::Frame::default()
            },
            &mut wire,
        );
        match conn.pump(Some(&wire)) {
            Ok(o) => out.extend(o),
            Err(_) => break,
        }
    }
    assert_eq!(close_code(&out), Some(1009));
}

/// With liveness on, a connection still waiting for its upgrade
/// sends no probe, so it parks until the death check, not for 0.
#[test]
fn an_unready_link_waits_for_its_death_check() {
    let mut conn = Server::new().accept_ws_mux();
    conn.set_link_liveness(Duration::from_millis(10), Duration::from_secs(10));
    conn.pump(None).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    conn.pump(None).unwrap();
    assert!(!conn.is_ready());
    let wait = TcpServeConn::next_wait(&conn).unwrap();
    assert!(wait > Duration::from_secs(5), "parks for {wait:?}");
}

/// With liveness on, a closing link skips its liveness check, so
/// the serve loop does not wake for it: the close is bounded by the
/// loop's own deadline instead.
#[test]
fn a_closing_link_parks_without_a_liveness_wait() {
    let mut conn = unwindowed();
    conn.set_link_liveness(Duration::from_millis(10), Duration::from_millis(20));
    let mut head = alloc::vec![0x82u8, 0xFF];
    head.extend_from_slice(&(64u64 << 20).to_be_bytes());
    head.extend_from_slice(&[1, 2, 3, 4]);
    conn.pump(Some(&head)).unwrap();
    assert!(conn.closing());
    // past the death check's deadline: an open link would be due
    std::thread::sleep(Duration::from_millis(40));
    assert_eq!(TcpServeConn::next_wait(&conn), None);
}
