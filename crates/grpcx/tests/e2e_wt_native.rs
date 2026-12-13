#![cfg(feature = "transport-wt")]

use grpcx::{
    CallFuture, Liveness, Metadata, Method, RpcError, RpcKind, Server, Status, StatusCode,
    StreamChannel, StreamRx, StreamTx, StreamingService,
};
use grpcx_crypto::TlsConfig;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const SERVICE: &str = "test.v1.NativeWt";
const NAME: &str = "relay.example.test";
const WITHIN: Duration = Duration::from_secs(15);

#[derive(Default)]
struct State {
    flood_count: AtomicUsize,
}

struct Service(Arc<State>);

impl StreamingService for Service {
    fn name(&self) -> &str {
        SERVICE
    }

    fn call(&self, method: &str, _: &Metadata, tx: StreamTx, rx: StreamRx) -> CallFuture {
        let state = Arc::clone(&self.0);
        match method {
            "Echo" => Box::pin(async move {
                while let Some(msg) = rx.recv().await.map_err(io_status)? {
                    tx.send(&msg).await.map_err(io_status)?;
                }
                Ok(Metadata {
                    headers: vec![("x-end".into(), b"ok".to_vec())],
                })
            }),
            "Flood" => Box::pin(async move {
                loop {
                    tx.send(&[23; 1024]).await.map_err(io_status)?;
                    state.flood_count.fetch_add(1, Ordering::Relaxed);
                }
            }),
            _ => Box::pin(async {
                Err(Status {
                    code: StatusCode::NotFound,
                    message: "missing".into(),
                })
            }),
        }
    }
}

fn io_status(error: RpcError) -> Status {
    Status {
        code: StatusCode::Internal,
        message: format!("{error:?}"),
    }
}

struct Fixture {
    addr: String,
    tls: TlsConfig,
    state: Arc<State>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Fixture {
    fn start() -> Self {
        let params = CertificateParams::new(vec![NAME.to_owned()]).unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let mut server_tls = TlsConfig::server(&[cert.der()], &key.serialize_der()).unwrap();
        server_tls.set_alpn(&[b"h3"]);
        let mut tls = TlsConfig::client();
        tls.add_root_cert(cert.der()).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap().to_string();

        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(State::default());
        let mut server = Server::new();
        server.register_streaming(Box::new(Service(Arc::clone(&state))));
        let server_stop = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            server
                .listen_wt_on_until(socket, &server_tls, &server_stop)
                .unwrap();
        });
        Self {
            addr,
            tls,
            state,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
}

fn open(channel: &StreamChannel, name: &str) -> (StreamTx, StreamRx) {
    let method = Method {
        service: SERVICE.into(),
        method: name.into(),
        kind: RpcKind::BidirectionalStreaming,
    };
    channel.open(&method, &Metadata::default()).unwrap()
}

// a refused handshake may end the connection before or after the call is opened
fn refused(channel: &StreamChannel) {
    let method = Method {
        service: SERVICE.into(),
        method: "Echo".into(),
        kind: RpcKind::BidirectionalStreaming,
    };
    let failure = match channel.open(&method, &Metadata::default()) {
        Ok((_tx, rx)) => {
            grpcx_rt::block_on(async { grpcx_rt::timeout(WITHIN, rx.recv()).await.unwrap() })
                .map(|_| ())
        }
        Err(e) => Err(e),
    };
    assert!(
        matches!(failure, Err(RpcError::Transport(_))),
        "{failure:?}"
    );
}

async fn round_trip(tx: &StreamTx, rx: &StreamRx, message: &[u8]) {
    tx.send(message).await.unwrap();
    assert_eq!(rx.recv().await.unwrap().as_deref(), Some(message));
}

#[test]
fn native_client_streams_and_parks_on_a_real_tls_listener() {
    let server = Fixture::start();
    let channel =
        StreamChannel::connect_wt(&server.addr, &server.tls, NAME, Some(Liveness::OFF)).unwrap();
    let (tx, rx) = open(&channel, "Echo");
    grpcx_rt::block_on(async {
        grpcx_rt::timeout(WITHIN, round_trip(&tx, &rx, b"before FIN"))
            .await
            .unwrap();
        assert!(channel.is_ready());
        grpcx_rt::sleep(Duration::from_millis(250)).await;
        let wakes = channel.wakeups();
        grpcx_rt::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            channel.wakeups(),
            wakes,
            "the quiet link should stay parked"
        );
        grpcx_rt::timeout(WITHIN, async {
            round_trip(&tx, &rx, &vec![17; 400 * 1024]).await;
            tx.close();
            assert_eq!(rx.recv().await.unwrap(), None);
            assert_eq!(
                rx.trailers().unwrap().headers,
                [("x-end".to_owned(), b"ok".to_vec())]
            );
        })
        .await
        .unwrap();
    });
}

#[test]
fn a_stalled_reader_does_not_hold_up_another_native_call() {
    let server = Fixture::start();
    let channel = StreamChannel::connect_wt(&server.addr, &server.tls, NAME, None).unwrap();
    let (_flood_tx, flood_rx) = open(&channel, "Flood");
    let (echo_tx, echo_rx) = open(&channel, "Echo");
    grpcx_rt::block_on(async {
        grpcx_rt::timeout(WITHIN, async {
            let stalled = loop {
                let before = server.state.flood_count.load(Ordering::Relaxed);
                grpcx_rt::sleep(Duration::from_millis(250)).await;
                let after = server.state.flood_count.load(Ordering::Relaxed);
                if before > 0 && before == after {
                    break after;
                }
            };
            assert!(stalled <= 3 * 1024, "server queued {stalled} KiB");
            round_trip(&echo_tx, &echo_rx, b"independent call").await;
            assert_eq!(server.state.flood_count.load(Ordering::Relaxed), stalled);
            for _ in 0..stalled {
                assert_eq!(flood_rx.recv().await.unwrap().unwrap(), [23; 1024]);
            }
            assert_eq!(flood_rx.recv().await.unwrap().unwrap(), [23; 1024]);
        })
        .await
        .unwrap();
    });
}

#[test]
fn native_client_rejects_an_untrusted_server_and_wrong_name() {
    let server = Fixture::start();
    for (tls, name) in [
        (&TlsConfig::client(), NAME),
        (&server.tls, "wrong.example.test"),
    ] {
        let channel = StreamChannel::connect_wt(&server.addr, tls, name, None).unwrap();
        refused(&channel);
        assert!(!channel.is_ready());
    }
}

#[test]
fn rejected_native_calls_leave_the_connection_usable() {
    let server = Fixture::start();
    let channel = StreamChannel::connect_wt(&server.addr, &server.tls, NAME, None).unwrap();
    let (_missing_tx, missing_rx) = open(&channel, "Missing");
    let method = Method {
        service: SERVICE.into(),
        method: "Echo".into(),
        kind: RpcKind::BidirectionalStreaming,
    };
    let headers = Metadata {
        headers: vec![("x-large".to_owned(), vec![0; 65_536])],
    };
    let (_over_limit_tx, over_limit_rx) = channel.open(&method, &headers).unwrap();
    let (tx, rx) = open(&channel, "Echo");
    grpcx_rt::block_on(async {
        grpcx_rt::timeout(WITHIN, async {
            assert!(matches!(
                missing_rx.recv().await,
                Err(RpcError::Status(Status {
                    code: StatusCode::NotFound,
                    ..
                }))
            ));
            assert!(matches!(
                over_limit_rx.recv().await,
                Err(RpcError::Codec(_))
            ));
            round_trip(&tx, &rx, b"still open").await;
        })
        .await
        .unwrap();
    });
}

#[test]
fn native_client_trusts_the_server_through_a_platform_verifier() {
    let server = Fixture::start();
    let calls = Arc::new(AtomicUsize::new(0));
    for accept in [true, false] {
        let counted = Arc::clone(&calls);
        let mut tls = TlsConfig::client();
        tls.set_cert_verifier(Arc::new(move |chain: &[&[u8]], name: &str| {
            counted.fetch_add(1, Ordering::Relaxed);
            assert_eq!((chain.len(), name), (1, NAME));
            if accept {
                Ok(())
            } else {
                Err(grpcx_crypto::CertRejected("untrusted".into()))
            }
        }))
        .unwrap();
        let channel = StreamChannel::connect_wt(&server.addr, &tls, NAME, None).unwrap();
        if accept {
            let (tx, rx) = open(&channel, "Echo");
            grpcx_rt::block_on(async {
                grpcx_rt::timeout(WITHIN, round_trip(&tx, &rx, b"verified"))
                    .await
                    .unwrap();
            });
        } else {
            refused(&channel);
        }
        assert_eq!(channel.is_ready(), accept);
    }
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}
