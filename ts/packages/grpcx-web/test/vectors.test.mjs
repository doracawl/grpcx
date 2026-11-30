// Byte-for-byte agreement with the Rust encoders: test/vectors/mux.txt is
// written by crates/grpcx/tests/kat_web_vectors.rs.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
  buildRequestHeaders,
  Call,
  GrpcError,
  decodeHeaderList,
  decodeMuxFrame,
  encodeHeaderList,
  encodeMessage,
  encodeMuxFrame,
  encodeRecord,
  encodeTimeout,
  MessageDecoder,
  metadata,
  MUX_DATA,
  MUX_HEADERS,
  MUX_PING,
  MUX_PONG,
  MUX_RST,
  MUX_TRAILERS,
  parseStatus,
  RecordDecoder,
} from "../lib/index.js";

const hex = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const v = Object.fromEntries(
  readFileSync(join(import.meta.dirname, "vectors", "mux.txt"), "utf8")
    .trim()
    .split("\n")
    .map((l) => l.split(" "))
    .map(([k, h]) => [k, hex(h ?? "")]),
);
const b = (s) => new TextEncoder().encode(s);
const s = (u) => new TextDecoder().decode(u);

const reqHeaders = () =>
  buildRequestHeaders("test.v1.Shapes", "Echo", "127.0.0.1:8080", [
    ["x-req", b("1")],
    ["x-bin", Uint8Array.of(0x00, 0xff, 0x7f)],
  ]);

test("gRPC message frames", () => {
  assert.deepEqual(encodeMessage(b("hello")), v["grpc-frame-hello"]);
  assert.deepEqual(encodeMessage(new Uint8Array(0)), v["grpc-frame-empty"]);
  const d = new MessageDecoder();
  const wire = v["grpc-frame-hello"];
  // every split point: pending, then the message
  for (let cut = 0; cut < wire.length; cut++) {
    const dd = new MessageDecoder();
    assert.deepEqual(dd.push(wire.subarray(0, cut)), []);
    assert.deepEqual(dd.push(wire.subarray(cut)).map(s), ["hello"]);
  }
  assert.throws(() => d.push(Uint8Array.of(7, 0, 0, 0, 1)), /compressed-flag/);
});

test("request header list", () => {
  assert.deepEqual(encodeHeaderList(reqHeaders()), v["header-list-request"]);
  const back = decodeHeaderList(v["header-list-request"]);
  assert.deepEqual(back, reqHeaders());
});

test("client mux frames", () => {
  assert.deepEqual(encodeMuxFrame(1, MUX_HEADERS, false, v["header-list-request"]), v["mux-headers-request-sid1"]);
  assert.deepEqual(encodeMuxFrame(1, MUX_DATA, true, encodeMessage(b("hello"))), v["mux-data-hello-end-sid1"]);
  assert.deepEqual(encodeMuxFrame(3, MUX_DATA, true, new Uint8Array(0)), v["mux-data-empty-end-sid3"]);
  assert.deepEqual(encodeMuxFrame(5, MUX_RST, false, new Uint8Array(0)), v["mux-rst-sid5"]);
  assert.deepEqual(encodeMuxFrame(0, MUX_PING, false, b("abc")), v["mux-ping"]);
  assert.deepEqual(encodeMuxFrame(0, MUX_PONG, false, b("abc")), v["mux-pong"]);
  assert.deepEqual(encodeRecord(v["mux-data-hello-end-sid1"]), v["record-data-hello-end-sid1"]);
});

test("server mux frames decode", () => {
  const h = decodeMuxFrame(v["mux-response-headers-sid1"]);
  assert.equal(h.streamId, 1);
  assert.equal(h.type, MUX_HEADERS);
  assert.equal(h.end, false);
  assert.equal(s(decodeHeaderList(h.payload)[0][1]), "200");

  const d = decodeMuxFrame(v["mux-data-two-messages-sid7"]);
  assert.equal(d.streamId, 7);
  assert.deepEqual(new MessageDecoder().push(d.payload).map(s), ["a", "bc"]);

  const ok = decodeMuxFrame(v["mux-trailers-ok-sid1"]);
  assert.equal(ok.type, MUX_TRAILERS);
  assert.equal(ok.end, true);
  const okSt = parseStatus(decodeHeaderList(ok.payload));
  assert.equal(okSt.code, 0);
  assert.deepEqual(okSt.trailers, metadata({ "x-t": "v" }));

  const denied = parseStatus(decodeHeaderList(decodeMuxFrame(v["mux-trailers-denied-sid1"]).payload));
  assert.equal(denied.code, 7);
  assert.equal(denied.message, "denied: 王 100%");

  const only = decodeMuxFrame(v["mux-trailers-only-denied-sid9"]);
  assert.equal(only.type, MUX_HEADERS);
  assert.equal(only.end, true);
  assert.equal(parseStatus(decodeHeaderList(only.payload)).code, 7);

  const recs = new RecordDecoder();
  const rec = v["record-data-hello-end-sid1"];
  assert.deepEqual(recs.push(rec.subarray(0, 3)), []);
  assert.deepEqual(recs.push(rec.subarray(3)), [v["mux-data-hello-end-sid1"]]);
});

test("hostile mux input is rejected", () => {
  assert.throws(() => decodeMuxFrame(Uint8Array.of(0, 0, 0, 1)), /short frame/);
  assert.throws(() => decodeMuxFrame(Uint8Array.of(0, 0, 0, 0, MUX_DATA)), /reserved/);
  assert.throws(() => decodeMuxFrame(Uint8Array.of(0, 0, 0, 1, MUX_PING)), /ping\/pong/);
  assert.throws(() => decodeMuxFrame(Uint8Array.of(0, 0, 0, 1, 0x7f)), /unknown frame type/);
  assert.throws(() => decodeHeaderList(Uint8Array.of(0, 5, 0x61)), /truncated/);
  assert.throws(() => decodeHeaderList(Uint8Array.of(0, 1, 0xff, 0, 0)), /non-UTF-8/);
  assert.throws(() => new RecordDecoder().push(Uint8Array.of(0x04, 0, 0, 1)), /size cap/);
  assert.throws(() => new MessageDecoder(10).push(Uint8Array.of(0, 0, 0, 0, 11)), /exceeds the cap/);
});

test("grpc-timeout", () => {
  for (const ms of [0, 50, 1_500, 99_999, 100_000, 200_000_000, 7_200_000_000_000]) {
    assert.equal(encodeTimeout(ms), s(v[`timeout-ms-${ms}`]), `ms ${ms}`);
  }
});

test("decoders take input one byte at a time", () => {
  const rec = v["record-data-hello-end-sid1"];
  const recs = new RecordDecoder();
  const got = [];
  for (const byte of rec) got.push(...recs.push(Uint8Array.of(byte)));
  assert.deepEqual(got, [v["mux-data-hello-end-sid1"]]);
  const msgs = new MessageDecoder();
  const wire = v["mux-data-two-messages-sid7"].subarray(5);
  const out = [];
  for (const byte of wire) out.push(...msgs.push(Uint8Array.of(byte)));
  assert.deepEqual(out.map(s), ["a", "bc"]);
  assert.equal(msgs.pendingBytes, 0);
});

test("a non-OK status wins over a truncated message", async () => {
  const sink = { write: async () => {}, reset() {}, release() {} };
  const call = new Call(Promise.resolve(sink), [], {});
  const h = decodeMuxFrame(v["mux-response-headers-sid1"]);
  call.onFrame(h.type, h.end, h.payload);
  call.onFrame(MUX_DATA, false, Uint8Array.of(0, 0, 0, 0, 9, 1, 2));
  const t = decodeMuxFrame(v["mux-trailers-denied-sid1"]);
  call.onFrame(t.type, t.end, t.payload);
  await assert.rejects(call.trailers, (e) => e instanceof GrpcError && e.code === 7);
});
