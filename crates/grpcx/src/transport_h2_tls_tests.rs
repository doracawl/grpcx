// The TLS transport on a real socket.

use super::*;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
const SOCKET: (i32, i32) = (1, 7);
#[cfg(target_os = "macos")]
const SOCKET: (i32, i32) = (0xffff, 0x1001);

unsafe extern "C" {
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const core::ffi::c_void, len: u32) -> i32;
}

fn small_send_buffer(s: &std::net::TcpStream) {
    let bytes: i32 = 4096;
    // SAFETY: a pointer to a live i32 and its size
    let r = unsafe {
        setsockopt(
            s.as_raw_fd(),
            SOCKET.0,
            SOCKET.1,
            core::ptr::from_ref(&bytes).cast(),
            4,
        )
    };
    assert_eq!(r, 0);
}

/// A server handshake whose flight the client does not read
/// queues what the socket refuses and returns, instead of
/// waiting for room inside the runtime worker driving it.
#[test]
fn a_server_handshake_never_waits_for_socket_room() {
    let params = rcgen::CertificateParams::new(vec!["loopback.example".into()]).unwrap();
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let der = cert.der().to_vec();
    // a chain far larger than both socket buffers
    let chain: Vec<&[u8]> = (0..4096).map(|_| der.as_slice()).collect();
    let server_cfg = TlsConfig::server(&chain, &kp.serialize_der()).unwrap();
    let client_cfg = TlsConfig::client();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    small_send_buffer(&accepted);
    let mut server = TlsTransport::accept_stream(accepted, &server_cfg).unwrap();
    let mut hs = ClientHandshake::new(&client_cfg, "loopback.example").unwrap();
    client.write_all(&hs.take_handshake_bytes()).unwrap();

    let t0 = Instant::now();
    let mut backlog = 0;
    while backlog == 0 && t0.elapsed() < Duration::from_secs(2) {
        assert_eq!(server.recv().unwrap(), None);
        backlog = server.flush().unwrap();
    }
    let took = t0.elapsed();
    assert!(backlog > 0, "the flight fit the socket buffers");
    assert!(
        took < Duration::from_secs(2),
        "the handshake waited {took:?}"
    );
    drop(client);
}
