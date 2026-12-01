//! Golden vectors for the browser client (`ts/packages/grpcx-web`): the
//! gRPC message frame, the mux frame grammar, header lists, the tcp-mux
//! record shell and `grpc-timeout`, all produced by this crate's encoders.
//! The TypeScript tests encode and decode the same vectors byte for byte.
//! `GRPCX_WRITE_WEB_VECTORS=1` rewrites the file after an intended change.

use std::fmt::Write as _;
use std::time::Duration;

use grpcx::{
    GrpcTimeout, MUX_DATA, MUX_HEADERS, MUX_TRAILERS, MessageFrame, Metadata, Status, StatusCode,
    encode_frame, encode_header_list, encode_mux_frame, encode_request_headers,
    encode_response_headers, encode_trailers,
};

const MUX_PING: u8 = 0x04;
const MUX_PONG: u8 = 0x05;
const MUX_RST: u8 = 0x06;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn grpc(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(
        &MessageFrame {
            compressed: false,
            payload: payload.to_vec(),
        },
        &mut out,
    );
    out
}

fn md(pairs: &[(&str, &[u8])]) -> Metadata {
    Metadata {
        headers: pairs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_vec()))
            .collect(),
    }
}

/// The request list this crate builds, with the browser client's
/// `user-agent` value in place of this crate's.
fn request_headers() -> Metadata {
    let user = md(&[("x-req", b"1"), ("x-bin", &[0x00, 0xff, 0x7f])]);
    let mut h = encode_request_headers("test.v1.Shapes", "Echo", "127.0.0.1:8080", &user);
    for (name, value) in &mut h.headers {
        if name == "user-agent" {
            *value = b"grpcx-web/0.1.0".to_vec();
        }
    }
    h
}

fn record(frame: &[u8]) -> Vec<u8> {
    let mut out = (frame.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(frame);
    out
}

fn vectors() -> String {
    let req = encode_header_list(&request_headers());
    let failed = Status {
        code: StatusCode::PermissionDenied,
        message: "denied: \u{738b} 100%".to_string(),
    };
    let trailing = md(&[("x-t", b"v")]);
    let mut only = encode_response_headers();
    only.headers
        .extend(encode_trailers(&failed, &Metadata::default()).headers);
    let data = encode_mux_frame(1, MUX_DATA, true, &grpc(b"hello"));

    let rows: Vec<(&str, Vec<u8>)> = vec![
        ("grpc-frame-hello", grpc(b"hello")),
        ("grpc-frame-empty", grpc(b"")),
        ("header-list-request", req.clone()),
        (
            "mux-headers-request-sid1",
            encode_mux_frame(1, MUX_HEADERS, false, &req),
        ),
        ("mux-data-hello-end-sid1", data.clone()),
        (
            "mux-data-empty-end-sid3",
            encode_mux_frame(3, MUX_DATA, true, &[]),
        ),
        (
            "mux-data-two-messages-sid7",
            encode_mux_frame(7, MUX_DATA, false, &[grpc(b"a"), grpc(b"bc")].concat()),
        ),
        ("mux-rst-sid5", encode_mux_frame(5, MUX_RST, false, &[])),
        ("mux-ping", encode_mux_frame(0, MUX_PING, false, b"abc")),
        ("mux-pong", encode_mux_frame(0, MUX_PONG, false, b"abc")),
        (
            "mux-response-headers-sid1",
            encode_mux_frame(
                1,
                MUX_HEADERS,
                false,
                &encode_header_list(&encode_response_headers()),
            ),
        ),
        (
            "mux-trailers-ok-sid1",
            encode_mux_frame(
                1,
                MUX_TRAILERS,
                true,
                &encode_header_list(&encode_trailers(&Status::default(), &trailing)),
            ),
        ),
        (
            "mux-trailers-denied-sid1",
            encode_mux_frame(
                1,
                MUX_TRAILERS,
                true,
                &encode_header_list(&encode_trailers(&failed, &trailing)),
            ),
        ),
        (
            "mux-trailers-only-denied-sid9",
            encode_mux_frame(9, MUX_HEADERS, true, &encode_header_list(&only)),
        ),
        ("record-data-hello-end-sid1", record(&data)),
    ];
    let mut out = String::new();
    for (name, bytes) in rows {
        let _ = writeln!(out, "{name} {}", hex(&bytes));
    }
    for ms in [
        0u64,
        50,
        1_500,
        99_999,
        100_000,
        200_000_000,
        7_200_000_000_000,
    ] {
        let (_, v) = GrpcTimeout::from_duration(Duration::from_millis(ms)).to_header();
        let _ = writeln!(out, "timeout-ms-{ms} {}", hex(&v));
    }
    out
}

#[test]
fn web_client_vectors_match_the_encoders() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../ts/packages/grpcx-web/test/vectors/mux.txt");
    let want = vectors();
    if std::env::var_os("GRPCX_WRITE_WEB_VECTORS").is_some() {
        std::fs::write(&path, &want).unwrap();
    }
    let have = std::fs::read_to_string(&path).expect("vector file");
    assert_eq!(have, want, "regenerate with GRPCX_WRITE_WEB_VECTORS=1");
}
