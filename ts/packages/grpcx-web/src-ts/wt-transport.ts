// gRPC over the browser's WebTransport: each call is one bidirectional
// stream carrying tcp-mux records (`u32-BE length || mux frame`) for mux
// stream id 1; flow control is the QUIC stream's own

import { asGrpcError, type Call, type CallSink } from "./call.js";
import { decodeMuxFrame, encodeMuxFrame, encodeRecord, MUX_RST, RecordDecoder } from "./mux.js";
import { GrpcError, StatusCode } from "./status.js";
import type { Transport } from "./transport.js";

/** The part of the browser's WebTransport this transport uses. */
export interface WebTransportSession {
  createBidirectionalStream(): Promise<{
    readable: ReadableStream<Uint8Array>;
    writable: WritableStream<Uint8Array>;
  }>;
  readonly closed: Promise<unknown>;
  close(): void;
}

export interface WebTransportOptions {
  /** `https://` url of the server's WebTransport endpoint (grpcx: path `/grpcx`). */
  url: string;
  /** `:authority` for every call (default: the url's host). */
  authority?: string;
  /** For self-signed certificates: sha-256 of the DER certificate. */
  serverCertificateHashes?: Array<{ algorithm: "sha-256"; value: BufferSource }>;
}

type WebTransportOptions_ = ConstructorParameters<typeof WebTransport>[1];

const CALL_SID = 1;
const RECORD_SLACK = 64 * 1024;
const EMPTY = new Uint8Array(0);

export class WebTransportTransport implements Transport {
  readonly kind = "webtransport" as const;
  readonly closed: Promise<void>;
  private readonly calls = new Set<Call>();
  private dead: GrpcError | undefined;

  private constructor(
    private readonly wt: WebTransportSession,
    readonly authority: string,
  ) {
    this.closed = wt.closed.then(
      () => this.die(new GrpcError(StatusCode.Unavailable, "webtransport session closed")),
      () => this.die(new GrpcError(StatusCode.Unavailable, "webtransport session lost")),
    );
  }

  static async connect(opts: WebTransportOptions): Promise<WebTransportTransport> {
    if (typeof WebTransport === "undefined") {
      throw new GrpcError(StatusCode.Unavailable, "WebTransport unsupported");
    }
    const init: WebTransportOptions_ = opts.serverCertificateHashes
      ? { serverCertificateHashes: opts.serverCertificateHashes }
      : {};
    const wt = new WebTransport(opts.url, init);
    try {
      await wt.ready;
    } catch (e) {
      throw new GrpcError(StatusCode.Unavailable, `webtransport connect failed: ${String(e)}`);
    }
    return new WebTransportTransport(wt, opts.authority ?? new URL(opts.url).host);
  }

  /**
   * Carry calls over an already-ready session: anything with WebTransport's
   * `createBidirectionalStream`, `closed` and `close` (a polyfill, or a test
   * harness that maps each stream onto its own connection).
   */
  static over(session: WebTransportSession, authority: string): WebTransportTransport {
    return new WebTransportTransport(session, authority);
  }

  async open(call: Call): Promise<CallSink> {
    if (this.dead) throw this.dead;
    const bidi = await this.wt.createBidirectionalStream().catch((e: unknown) => {
      throw new GrpcError(StatusCode.Unavailable, `stream open failed: ${String(e)}`);
    });
    const writer = bidi.writable.getWriter();
    const reader = bidi.readable.getReader();
    this.calls.add(call);
    void this.readLoop(call, reader);
    return new StreamSink(writer, reader, () => this.calls.delete(call));
  }

  close(): void {
    this.wt.close();
  }

  private async readLoop(call: Call, reader: ReadableStreamDefaultReader<Uint8Array>): Promise<void> {
    // one record holds one mux frame: a header list or one message
    const records = new RecordDecoder(call.maxMessageBytes + RECORD_SLACK);
    try {
      for (;;) {
        await call.readyForMore();
        if (call.isDone) {
          reader.cancel().catch(() => {});
          return;
        }
        const { value, done } = await reader.read();
        if (done) break;
        for (const rec of records.push(value)) {
          const f = decodeMuxFrame(rec);
          if (f.streamId !== CALL_SID) {
            throw new GrpcError(StatusCode.Internal, "webtransport: unexpected mux stream id");
          }
          call.onFrame(f.type, f.end, f.payload);
        }
      }
      call.fail(new GrpcError(StatusCode.Internal, "stream ended without a status"));
    } catch (e) {
      if (!call.isDone) call.abort(asGrpcError(e));
    }
  }

  private die(err: GrpcError): void {
    if (this.dead) return;
    this.dead = err;
    for (const c of [...this.calls]) c.fail(err);
    this.calls.clear();
  }
}

/** One call's stream. A send side not yet fully closed is reset when the call ends. */
class StreamSink implements CallSink {
  private state: "open" | "closing" | "closed" = "open";

  constructor(
    private readonly writer: WritableStreamDefaultWriter<Uint8Array>,
    private readonly reader: ReadableStreamDefaultReader<Uint8Array>,
    private readonly forget: () => void,
  ) {}

  async write(type: number, end: boolean, payload: Uint8Array): Promise<void> {
    await this.writer.ready;
    const done = this.writer.write(encodeRecord(encodeMuxFrame(CALL_SID, type, end, payload)));
    if (!end) {
      done.catch(() => {});
      return;
    }
    this.state = "closing";
    await done;
    await this.writer.close();
    this.state = "closed";
  }

  reset(): void {
    // with room on the send side an RST record goes out before the FIN; a
    // side blocked on flow control (or mid-close) could not deliver it, so
    // it is reset; once closed, cancelling the read side (STOP_SENDING) is
    // the only signal left
    if (this.state === "open" && (this.writer.desiredSize ?? 0) > 0) {
      this.state = "closing";
      this.writer
        .write(encodeRecord(encodeMuxFrame(CALL_SID, MUX_RST, false, EMPTY)))
        .then(() => this.writer.close())
        .then(() => {
          this.state = "closed";
        })
        .catch(() => {});
    } else {
      this.abortSend();
    }
    this.reader.cancel().catch(() => {});
  }

  release(): void {
    // frees the stream and settles any write waiting on flow control
    this.abortSend();
    this.forget();
  }

  private abortSend(): void {
    if (this.state === "closed") return;
    this.state = "closed";
    this.writer.abort().catch(() => {});
  }
}
