# @grpcx/web

gRPC from the browser to a [grpcx](../../../README.md) server. No runtime
dependencies.

- **WebTransport** first: one bidirectional stream per call, so a slow
  reader holds back only its own call (QUIC flow control).
- **WebSocket** fallback speaking `grpcx/ws-mux`: every call multiplexed on
  one connection. Uses `WebSocketStream` where the browser has it (sends wait
  on the socket's writer), else the classic `WebSocket` (sends wait while
  `bufferedAmount` is above a high-water mark).

The wire formats are in `crates/grpcx/SPEC.md` (sections `grpcx/ws-mux`,
`grpcx/tcp-mux`, gRPC over WebTransport).

## Use

```ts
import { connect, GrpcError, StatusCode } from "@grpcx/web";

const client = await connect({
  webTransport: { url: "https://example.com:4433/grpcx" },
  webSocket: { url: "wss://example.com/grpcx-ws-mux" },
});
console.log(client.kind); // "webtransport" or "websocket"

// unary
const reply = await client.unary("greeter.v1.Greeter", "SayHello", requestBytes, {
  timeoutMs: 2000,
});

// server streaming
for await (const msg of client.serverStreaming("feed.v1.Feed", "Watch", req)) {
  handle(msg);
}

// client streaming and bidi: send() resolves when the transport takes more
const call = client.bidi("chat.v1.Chat", "Talk", { signal: abortController.signal });
await call.send(first);
await call.send(second);
await call.closeSend();
for await (const msg of call) handle(msg);
const trailers = await call.trailers; // rejects with GrpcError on a non-OK status
```

Messages are bytes (`Uint8Array`); bring your own protobuf codec.

`CallOptions`: `metadata`, `timeoutMs` (sent as `grpc-timeout` and enforced
locally), `signal` (cancels the call), `maxMessageBytes` (default 4 MiB per
response message), `highWaterMark` (unread response bytes before reading
pauses, default 1 MiB). On WebSocket, ws-mux has no per-call window: a call
whose unread responses exceed `maxOverfill` (default 8 MiB) fails with
`RESOURCE_EXHAUSTED` rather than stalling the other calls.

Self-signed WebTransport servers: pass
`serverCertificateHashes: [{ algorithm: "sha-256", value: derSha256 }]`.

## Test

The suite in `test/suite.mjs` runs unchanged on every transport against the
`web_test_server` example (`cargo build -p grpcx --example web_test_server`).
`test/run-in-container.sh` runs it in the official Playwright image with the
server on the host network: the Rust golden vectors
(`test/vectors/mux.txt`, written by `crates/grpcx/tests/kat_web_vectors.rs`),
the WebTransport stream mapping in Node, and headless Chromium over both
WebSocket APIs (plus WebTransport when `WT_URL` and `WT_CERT_SHA256` name a
server). `test/run-browser-suite.sh` does the whole run on a Linux machine
with cargo and docker: it starts `web_test_server` with its WebTransport
listener (`Server::listen_wt`, a short-lived certificate whose SHA-256 the
server writes to a file) and runs the container, Playwright 1.65.1 unless
`PLAYWRIGHT_VERSION` says otherwise.

This package is not part of the npm workspace in `ts/`: it has no
dependencies and builds with `tsc` alone.

## License

Apache-2.0 OR MIT
