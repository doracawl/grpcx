use super::*;
use crate::{
    CallFuture, Metadata, Method, RpcKind, Server, Status, StatusCode, StreamRx, StreamTx,
    StreamingService,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;

const NAME: &str = "relay.example.test";

struct Echo;

impl StreamingService for Echo {
    fn name(&self) -> &str {
        "test.WtAddresses"
    }

    fn call(&self, _: &str, _: &Metadata, tx: StreamTx, rx: StreamRx) -> CallFuture {
        fn internal(error: RpcError) -> Status {
            Status {
                code: StatusCode::Internal,
                message: format!("{error:?}"),
            }
        }

        Box::pin(async move {
            let msg = rx.recv().await.map_err(internal)?.ok_or_else(|| Status {
                code: StatusCode::InvalidArgument,
                message: "expected an echo request".into(),
            })?;
            tx.send(&msg).await.map_err(internal)?;
            Ok(Metadata::default())
        })
    }
}

#[test]
fn an_unresponsive_first_address_keeps_pending_calls_for_the_next_address() {
    let blocked = UdpSocket::bind("127.0.0.1:0").unwrap();
    let first = blocked.local_addr().unwrap();
    let listener = UdpSocket::bind((Ipv6Addr::LOCALHOST, first.port())).unwrap();
    let second = listener.local_addr().unwrap();
    blocked.set_nonblocking(true).unwrap();

    let params = CertificateParams::new(vec![NAME.to_owned()]).unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let mut server_tls = TlsConfig::server(&[cert.der()], &key.serialize_der()).unwrap();
    server_tls.set_alpn(&[b"h3"]);
    let mut client_tls = TlsConfig::client();
    client_tls.add_root_cert(cert.der()).unwrap();

    let channel = connect_resolved(
        vec![first, second],
        &client_tls,
        NAME,
        None,
        Duration::from_secs(5),
    )
    .unwrap();
    let method = Method {
        service: "test.WtAddresses".into(),
        method: "Echo".into(),
        kind: RpcKind::BidirectionalStreaming,
    };
    let (tx, rx) = channel.open(&method, &Metadata::default()).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = Arc::clone(&stop);
    let thread = thread::spawn(move || {
        let mut server = Server::new();
        server.register_streaming(Box::new(Echo));
        server
            .listen_wt_on_until(listener, &server_tls, &server_stop)
            .unwrap();
    });
    let outcome = grpcx_rt::block_on(grpcx_rt::timeout(Duration::from_secs(7), async {
        tx.send(b"fallback").await?;
        tx.close();
        rx.recv().await
    }));
    drop(channel);
    stop.store(true, Ordering::Release);
    thread.join().unwrap();

    assert_eq!(outcome.unwrap().unwrap().as_deref(), Some(&b"fallback"[..]));
    assert!(
        blocked.recv(&mut [0; 2048]).unwrap() >= 1200,
        "the first address received a QUIC Initial"
    );
}
