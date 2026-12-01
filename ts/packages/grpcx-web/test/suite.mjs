// The transport-neutral suite. Runs in the browser (WebTransport and
// WebSocket) and in Node (the WebTransport per-stream mapping over TCP),
// always against the Rust `web_test_server` example.

import { GrpcError, metadata, StatusCode } from "../lib/index.js";

const SVC = "test.v1.Shapes";
const enc = new TextEncoder();
const dec = new TextDecoder();
const b = (s) => enc.encode(s);
const s = (u) => dec.decode(u);

function check(cond, msg) {
  if (!cond) throw new Error(msg);
}

async function expectStatus(promise, code) {
  try {
    await promise;
  } catch (e) {
    check(e instanceof GrpcError, `expected GrpcError, got ${e}`);
    check(e.code === code, `expected status ${code}, got ${e.code} (${e.message})`);
    return e;
  }
  throw new Error(`expected status ${code}, got OK`);
}

async function stillWorks(c) {
  check(s(await c.unary(SVC, "Echo", b("after"))) === "after", "connection unusable afterwards");
}

const tests = {
  async "unary echo"(c) {
    check(s(await c.unary(SVC, "Echo", b("ping"))) === "ping", "echo mismatch");
  },
  async "unary empty request"(c) {
    check((await c.unary(SVC, "Echo", new Uint8Array(0))).length === 0, "expected empty");
  },
  async "metadata out, trailing metadata back"(c) {
    const call = c.call(SVC, "Trailing", { metadata: metadata({ "x-req": "1" }) });
    await call.closeSend(b("t"));
    check(s(await call.response()) === "t", "response mismatch");
    const tr = await call.trailers;
    check(tr.length === 1 && tr[0][0] === "x-t" && s(tr[0][1]) === "v", "trailing metadata");
  },
  async "error status with percent-encoded message"(c) {
    const e = await expectStatus(c.unary(SVC, "Fail", b("")), StatusCode.PermissionDenied);
    check(e.message === "denied: 王 100%", `message ${JSON.stringify(e.message)}`);
  },
  async "unknown method is UNIMPLEMENTED"(c) {
    await expectStatus(c.unary(SVC, "Nope", b("")), StatusCode.Unimplemented);
  },
  async "server streaming"(c) {
    const got = (await c.serverStreaming(SVC, "Fanout", b("x")).collect()).map(s);
    check(got.join(",") === "x0,x1,x2", got.join(","));
  },
  async "client streaming"(c) {
    const call = c.clientStreaming(SVC, "Collect");
    for (const m of ["a", "b", "c"]) await call.send(b(m));
    await call.closeSend();
    check(s(await call.response()) === "abc", "collect mismatch");
  },
  async "bidi streaming"(c) {
    const call = c.bidi(SVC, "Chat");
    for (const m of ["1", "2", "3"]) await call.send(b(m));
    await call.closeSend();
    const got = [];
    for await (const m of call) got.push(s(m));
    check(got.join(",") === "re:1,re:2,re:3", got.join(","));
  },
  async "50 concurrent calls"(c) {
    const got = await Promise.all(
      Array.from({ length: 50 }, (_, i) => c.unary(SVC, "Echo", b(`m${i}`))),
    );
    got.forEach((u, i) => check(s(u) === `m${i}`, `call ${i}`));
  },
  // 3 MiB: three times the send high-water mark, within the 4 MiB a
  // plain (non-streaming) service collects per call
  async "3 MiB client stream under send backpressure"(c, t) {
    const call = c.clientStreaming(SVC, "Sum");
    const chunk = new Uint8Array(64 * 1024).fill(7);
    let peak = 0;
    for (let i = 0; i < 48; i++) {
      await call.send(chunk);
      if (t.bufferedAmount) peak = Math.max(peak, t.bufferedAmount());
    }
    await call.closeSend();
    check(s(await call.response()) === "48/3145728", "sum mismatch");
    // classic WebSocket: a resolved send leaves at most the high-water mark
    // plus the frame just queued
    check(peak <= 1024 * 1024 + 70 * 1024, `bufferedAmount peaked at ${peak}`);
  },
  async "4 MiB server stream"(c) {
    const got = await c.serverStreaming(SVC, "Big", b("64")).collect();
    check(got.length === 64, `got ${got.length}`);
    check(got.every((m, i) => m.length === 65536 && m[0] === i % 251), "content");
  },
  async "message over the receive cap is RESOURCE_EXHAUSTED"(c) {
    const call = c.serverStreaming(SVC, "Big", b("1"), { maxMessageBytes: 1000 });
    await expectStatus(call.collect(), StatusCode.ResourceExhausted);
    await stillWorks(c);
  },
  async "deadline exceeded"(c) {
    const t0 = Date.now();
    await expectStatus(c.unary(SVC, "Slow", b("2000"), { timeoutMs: 100 }), StatusCode.DeadlineExceeded);
    check(Date.now() - t0 < 1500, "deadline fired late");
    await stillWorks(c);
  },
  async "cancel through AbortSignal"(c) {
    const ac = new AbortController();
    const p = c.unary(SVC, "Slow", b("1000"), { signal: ac.signal });
    setTimeout(() => ac.abort(), 50);
    await expectStatus(p, StatusCode.Cancelled);
    await stillWorks(c);
  },
  async "a call ending with its send side open frees its stream"(c) {
    // the test server answers only after the request stream ends, so the
    // call ends locally (deadline) with its send side still open
    const call = c.clientStreaming(SVC, "Collect", { timeoutMs: 200 });
    await call.send(b("x"));
    await expectStatus(call.response(), StatusCode.DeadlineExceeded);
    await expectStatus(call.send(b("y")), StatusCode.Cancelled);
    // more calls than a browser's default limit of concurrent streams
    for (let i = 0; i < 120; i++) await stillWorks(c);
  },
  async "invalid options are INVALID_ARGUMENT"(c) {
    for (const timeoutMs of [-1, NaN]) {
      await expectStatus(c.unary(SVC, "Echo", b(""), { timeoutMs }), StatusCode.InvalidArgument);
    }
    for (const maxMessageBytes of [NaN, -1]) {
      await expectStatus(c.unary(SVC, "Echo", b(""), { maxMessageBytes }), StatusCode.InvalidArgument);
    }
    const huge = [["x-big", new Uint8Array(70000)]];
    await expectStatus(c.unary(SVC, "Echo", b(""), { metadata: huge }), StatusCode.InvalidArgument);
    // above setTimeout's range: no local timer, the call completes
    check(s(await c.unary(SVC, "Echo", b("far"), { timeoutMs: 2 ** 31 })) === "far", "far deadline");
  },
  async "unread responses: stream transports pause, ws-mux caps"(c) {
    const call = c.serverStreaming(SVC, "Big", b("200"), { highWaterMark: 64 * 1024 });
    await new Promise((r) => setTimeout(r, 300));
    if (c.kind === "websocket") {
      // ws-mux has no per-stream window: past maxOverfill the call fails
      await expectStatus(call.collect(), StatusCode.ResourceExhausted);
      await stillWorks(c);
    } else {
      const got = await call.collect();
      check(got.length === 200, `got ${got.length}`);
    }
  },
};

/** Run every test; never throws. Returns `[{ name, ok, error, ms }]`. */
export async function runSuite(client, transport) {
  const results = [];
  for (const [name, fn] of Object.entries(tests)) {
    const t0 = Date.now();
    try {
      await fn(client, transport);
      results.push({ name, ok: true, ms: Date.now() - t0 });
    } catch (e) {
      results.push({ name, ok: false, error: String(e?.stack ?? e), ms: Date.now() - t0 });
    }
  }
  return results;
}
