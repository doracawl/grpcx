//! Flow control (RFC 9000 §4) on an intra-process loopback:
//! a receiver that stops reading stops its sender within one
//! window, reading re-opens the flow, and the connection
//! window bounds the sum over streams.

use grpcx_crypto::TlsConfig;
use grpcx_quic::{Error, QuicConnection, StreamId, TransportParams};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};

const SERVER_NAME: &str = "loopback.example";

fn endpoints(client_tp: Vec<u8>, server_tp: Vec<u8>) -> (QuicConnection, QuicConnection) {
    let params = CertificateParams::new(vec![SERVER_NAME.to_string()]).expect("params");
    let kp = KeyPair::generate_for(&PKCS_ED25519).expect("kp");
    let cert = params.self_signed(&kp).expect("cert");
    let (cert, key) = (cert.der().to_vec(), kp.serialize_der());
    let mut server_cfg = TlsConfig::server(&[&cert], &key).expect("server cfg");
    server_cfg.set_alpn(&[b"hq"]);
    let mut client_cfg = TlsConfig::client();
    client_cfg.add_root_cert(&cert).expect("root");
    client_cfg.set_alpn(&[b"hq"]);
    let client = QuicConnection::new_client(&client_cfg, SERVER_NAME, client_tp).expect("c");
    let server = QuicConnection::new_server(&server_cfg, server_tp).expect("s");
    (client, server)
}

fn established_pair(client_tp: Vec<u8>, server_tp: Vec<u8>) -> (QuicConnection, QuicConnection) {
    let (mut client, mut server) = endpoints(client_tp, server_tp);
    drive(&mut client, &mut server);
    assert!(client.is_established() && server.is_established());
    (client, server)
}

/// Deliver datagrams both ways until quiescent.
fn drive(client: &mut QuicConnection, server: &mut QuicConnection) {
    let to_server = client.pump(None).expect("client idle");
    try_drive(client, server, to_server, Vec::new()).expect("loopback");
}

/// [`drive`] from datagrams already in flight; the first
/// pump error of either side ends it.
fn try_drive(
    client: &mut QuicConnection,
    server: &mut QuicConnection,
    mut to_server: Vec<Vec<u8>>,
    mut to_client: Vec<Vec<u8>>,
) -> Result<(), Error> {
    for _ in 0..4096 {
        let mut next_server = Vec::new();
        let mut next_client = Vec::new();
        for dg in &to_client {
            next_server.extend(client.pump(Some(dg))?);
        }
        next_server.extend(client.pump(None)?);
        for dg in &to_server {
            next_client.extend(server.pump(Some(dg))?);
        }
        next_client.extend(server.pump(None)?);
        to_server = next_server;
        to_client = next_client;
        if to_server.is_empty() && to_client.is_empty() {
            return Ok(());
        }
    }
    panic!("loopback never went quiet");
}

fn pattern(i: usize) -> u8 {
    (i % 251) as u8
}

/// Write as much of `total` as the send buffer accepts.
fn fill(c: &mut QuicConnection, sid: StreamId, written: &mut usize, total: usize) {
    let cap = c.stream_send_capacity(sid).min(total - *written);
    if cap > 0 {
        let chunk: Vec<u8> = (*written..*written + cap).map(pattern).collect();
        c.write_stream(sid, &chunk, false).expect("write");
        *written += cap;
    }
}

fn buffered(c: &QuicConnection, sid: StreamId) -> usize {
    let mut v = Vec::new();
    c.peek_stream(sid, &mut v).0
}

#[test]
fn a_receiver_that_stops_reading_stops_the_sender() {
    const WINDOW: u64 = 64 * 1024;
    const TOTAL: usize = 2 << 20;
    let tp = TransportParams::with_windows(WINDOW, 1 << 20).encode();
    let (mut client, mut server) = established_pair(tp.clone(), tp);
    client.set_stream_send_buffer(128 * 1024);
    let sid = client.open_bi();

    // the server never reads: the client fills its credit,
    // then its own send buffer, then can write no more
    let mut written = 0;
    for _ in 0..64 {
        fill(&mut client, sid, &mut written, TOTAL);
        drive(&mut client, &mut server);
    }
    assert_eq!(buffered(&server, sid), WINDOW as usize);
    assert_eq!(client.stream_send_capacity(sid), 0);
    assert_eq!(written, WINDOW as usize + 128 * 1024);
    assert_eq!(client.stream_send_credit(sid), Some(0));

    // reading re-opens the flow; every byte arrives in order
    let mut got: Vec<u8> = Vec::new();
    for _ in 0..10_000 {
        fill(&mut client, sid, &mut written, TOTAL);
        drive(&mut client, &mut server);
        let mut chunk = Vec::new();
        server.read_stream(sid, &mut chunk);
        assert!(chunk.len() <= WINDOW as usize);
        got.extend_from_slice(&chunk);
        if got.len() == TOTAL {
            break;
        }
    }
    assert_eq!(got.len(), TOTAL);
    assert!(got.iter().enumerate().all(|(i, &b)| b == pattern(i)));
}

#[test]
fn the_connection_window_bounds_all_streams_together() {
    const STREAM: u64 = 64 * 1024;
    const CONN: u64 = 96 * 1024;
    let tp = TransportParams::with_windows(STREAM, CONN).encode();
    let (mut client, mut server) = established_pair(tp.clone(), tp);
    let a = client.open_bi();
    let b = client.open_bi();
    let (mut wa, mut wb) = (0, 0);
    for _ in 0..32 {
        fill(&mut client, a, &mut wa, STREAM as usize);
        fill(&mut client, b, &mut wb, 200 * 1024);
        drive(&mut client, &mut server);
    }
    let (ba, bb) = (buffered(&server, a), buffered(&server, b));
    assert_eq!(ba + bb, CONN as usize);
    assert!(ba <= STREAM as usize && bb < STREAM as usize);

    // draining stream a frees connection credit, which b may
    // use up to its own stream window
    let mut sink = Vec::new();
    server.read_stream(a, &mut sink);
    for _ in 0..32 {
        fill(&mut client, b, &mut wb, 200 * 1024);
        drive(&mut client, &mut server);
    }
    assert_eq!(buffered(&server, b), STREAM as usize);
}

#[test]
fn opaque_transport_parameters_keep_flow_control_off() {
    let (mut client, mut server) = established_pair(b"c".to_vec(), b"s".to_vec());
    let sid = client.open_bi();
    let big = vec![7u8; 4 << 20];
    client.write_stream(sid, &big, false).expect("write");
    for _ in 0..64 {
        drive(&mut client, &mut server);
    }
    assert_eq!(buffered(&server, sid), big.len());
    // no peer limit: only the bytes already sent count against u64::MAX
    assert_eq!(
        client.stream_send_credit(sid),
        Some(u64::MAX - big.len() as u64)
    );
}

#[test]
fn a_reset_stream_gives_its_unread_bytes_back_to_the_connection() {
    const STREAM: u64 = 64 * 1024;
    const CONN: u64 = 96 * 1024;
    let tp = TransportParams::with_windows(STREAM, CONN).encode();
    let (mut client, mut server) = established_pair(tp.clone(), tp);
    let a = client.open_bi();
    let b = client.open_bi();
    let (mut wa, mut wb) = (0, 0);
    for _ in 0..32 {
        fill(&mut client, a, &mut wa, STREAM as usize);
        drive(&mut client, &mut server);
    }
    assert_eq!(buffered(&server, a), STREAM as usize);

    // the sender abandons stream a; the receiver never reads it
    client.cancel_stream(a, 0x10c);
    for _ in 0..32 {
        fill(&mut client, b, &mut wb, 200 * 1024);
        drive(&mut client, &mut server);
    }
    assert_eq!(buffered(&server, b), STREAM as usize);
}

#[test]
fn a_long_run_of_cancelled_streams_never_stalls_the_connection() {
    const STREAM: u64 = 8 * 1024;
    const CONN: u64 = 16 * 1024;
    let tp = TransportParams::with_windows(STREAM, CONN).encode();
    let (mut client, mut server) = established_pair(tp.clone(), tp);
    // 300 calls: more than the 128 streams first allowed, and
    // each leaves 6000 bytes in flight past the client's
    // reclaim, far past the 16 KiB connection window
    for _ in 0..300 {
        let sid = client.open_bi();
        client.write_stream(sid, b"req", false).expect("write");
        drive(&mut client, &mut server);
        assert_eq!(server.accept_bi(), Some(sid));
        server
            .write_stream(sid, &[9u8; 6000], false)
            .expect("write");
        let late = server.pump(None).expect("server");
        assert!(!late.is_empty());
        client.cancel_stream(sid, 0x10c);
        client.close_stream(sid);
        try_drive(&mut client, &mut server, Vec::new(), late).expect("late data");
        for s in server.take_reset_streams() {
            server.close_stream(StreamId(s));
        }
        drive(&mut client, &mut server);
        client.take_reset_streams();
    }
    // a fresh call still gets its whole answer
    let sid = client.open_bi();
    client.write_stream(sid, b"req", false).expect("write");
    drive(&mut client, &mut server);
    assert_eq!(server.accept_bi(), Some(sid));
    let (mut written, total) = (0, 256 * 1024);
    let mut got = Vec::new();
    for _ in 0..1000 {
        fill(&mut server, sid, &mut written, total);
        drive(&mut client, &mut server);
        let mut chunk = Vec::new();
        client.read_stream(sid, &mut chunk);
        got.extend_from_slice(&chunk);
        if got.len() == total {
            break;
        }
    }
    assert_eq!(got.len(), total);
}

#[test]
fn streams_past_the_peer_limit_wait_for_max_streams() {
    let client_tp = TransportParams::default().encode();
    let server_tp = TransportParams {
        initial_max_streams_bidi: 2,
        ..TransportParams::default()
    };
    let (mut client, mut server) = established_pair(client_tp, server_tp.encode());
    let sids: Vec<StreamId> = (0..6).map(|_| client.open_bi()).collect();
    for (i, &sid) in sids.iter().enumerate() {
        client
            .write_stream(sid, &[i as u8; 100], true)
            .expect("write");
    }
    let mut done = Vec::new();
    for _ in 0..32 {
        drive(&mut client, &mut server);
        let mut open = Vec::new();
        while let Some(sid) = server.accept_bi() {
            open.push(sid);
        }
        assert!(open.len() <= 2, "{} streams open at once", open.len());
        for sid in open {
            let mut body = Vec::new();
            assert_eq!(server.read_stream(sid, &mut body), (100, true));
            server.close_stream(sid);
            done.push(sid);
        }
        if done.len() == sids.len() {
            break;
        }
    }
    assert_eq!(done, sids);
}

#[test]
fn undecodable_peer_parameters_fail_an_rfc_endpoint_only() {
    let real = TransportParams::default().encode();
    let handshake = |c: Vec<u8>, s: Vec<u8>| {
        let (mut client, mut server) = endpoints(c, s);
        let first = client.pump(None).expect("client hello");
        try_drive(&mut client, &mut server, first, Vec::new())
    };
    assert_eq!(
        handshake(real.clone(), b"grpcx-s".to_vec()),
        Err(Error::TransportParameter)
    );
    assert_eq!(
        handshake(b"grpcx-c".to_vec(), real.clone()),
        Err(Error::TransportParameter)
    );
    // a duplicated unknown id is undecodable too
    let mut dup = real.clone();
    dup.extend_from_slice(&[0x21, 0x00, 0x21, 0x00]);
    assert_eq!(handshake(real, dup), Err(Error::TransportParameter));
    assert_eq!(handshake(b"grpcx-c".to_vec(), b"grpcx-s".to_vec()), Ok(()));
}
