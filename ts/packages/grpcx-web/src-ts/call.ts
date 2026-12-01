// one rpc, transport-neutral: request frames go out through a CallSink,
// response mux frames come in through onFrame

import { DEFAULT_MAX_MESSAGE_BYTES, encodeMessage, MessageDecoder } from "./grpc-frame.js";
import { hasHeader, parseStatus } from "./headers.js";
import {
  decodeHeaderList,
  encodeHeaderList,
  MUX_DATA,
  MUX_HEADERS,
  MUX_RST,
  MUX_TRAILERS,
  MuxError,
} from "./mux.js";
import { GrpcError, type Metadata, StatusCode } from "./status.js";

const MAX_TIMER_MS = 0x7fff_ffff;

/** How a transport carries one call's outbound frames. */
export interface CallSink {
  /** Write one frame; resolves once the transport can take more. */
  write(type: number, end: boolean, payload: Uint8Array): Promise<void>;
  /** Abandon the call on the wire. */
  reset(): void;
  /** Drop transport-side state for the call. */
  release(): void;
}

export interface CallOptions {
  metadata?: Metadata;
  /** Deadline relative to the call start; sent as `grpc-timeout`. */
  timeoutMs?: number;
  signal?: AbortSignal;
  /** Cap on one response message (default 4 MiB). */
  maxMessageBytes?: number;
  /** Response bytes queued ahead of the reader before reads pause (default 1 MiB). */
  highWaterMark?: number;
}

export class Call implements AsyncIterable<Uint8Array> {
  /** Response messages; errors with the call's GrpcError. */
  readonly responses: ReadableStream<Uint8Array>;
  /** Trailing metadata on OK; rejects with GrpcError otherwise. */
  readonly trailers: Promise<Metadata>;

  private controller!: ReadableStreamDefaultController<Uint8Array>;
  private resolveTrailers!: (md: Metadata) => void;
  private rejectTrailers!: (e: GrpcError) => void;
  private readonly decoder: MessageDecoder;
  private leading: Metadata | undefined;
  private done = false;
  private sendClosed = false;
  private writeChain: Promise<void> = Promise.resolve();
  private pullWaiter: (() => void) | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private settleWrites!: () => void;
  private readonly ended = new Promise<void>((res) => {
    this.settleWrites = res;
  });
  private readonly onAbort = () => this.cancel();

  constructor(
    private readonly sink: Promise<CallSink>,
    headers: Metadata,
    private readonly opts: CallOptions,
  ) {
    // encode first: a bad header must not leave a timer or listener behind
    let headerList: Uint8Array;
    try {
      headerList = encodeHeaderList(headers);
    } catch (e) {
      throw new GrpcError(StatusCode.InvalidArgument, (e as Error).message);
    }
    this.decoder = new MessageDecoder(opts.maxMessageBytes);
    this.responses = new ReadableStream<Uint8Array>(
      {
        start: (c) => {
          this.controller = c;
        },
        pull: () => {
          this.pullWaiter?.();
          this.pullWaiter = undefined;
        },
      },
      { highWaterMark: opts.highWaterMark ?? 1024 * 1024, size: (m) => Math.max(1, m.length) },
    );
    this.trailers = new Promise<Metadata>((res, rej) => {
      this.resolveTrailers = res;
      this.rejectTrailers = rej;
    });
    // the error also reaches the reader of `responses`; a caller that only
    // iterates must not see an unhandled rejection here
    this.trailers.catch(() => {});
    // setTimeout fires at once above 2^31-1 ms; such a deadline is left to
    // the server through grpc-timeout
    if (opts.timeoutMs !== undefined && opts.timeoutMs <= MAX_TIMER_MS) {
      this.timer = setTimeout(
        () => this.abort(new GrpcError(StatusCode.DeadlineExceeded, "deadline exceeded")),
        opts.timeoutMs,
      );
    }
    if (opts.signal?.aborted) {
      queueMicrotask(this.onAbort);
    } else {
      opts.signal?.addEventListener("abort", this.onAbort, { once: true });
    }
    sink.catch((e: unknown) => this.fail(asGrpcError(e)));
    this.enqueueWrite(MUX_HEADERS, false, headerList).catch(() => {});
  }

  /** Send one request message; resolves when the transport accepts more. */
  send(message: Uint8Array): Promise<void> {
    this.checkSendOpen();
    return this.enqueueWrite(MUX_DATA, false, encodeMessage(message));
  }

  /** End the request stream, optionally carrying the last message. */
  closeSend(last?: Uint8Array): Promise<void> {
    this.checkSendOpen();
    this.sendClosed = true;
    const payload = last === undefined ? new Uint8Array(0) : encodeMessage(last);
    return this.enqueueWrite(MUX_DATA, true, payload);
  }

  /** Abandon the call; the server is told when the transport can. */
  cancel(): void {
    this.abort(new GrpcError(StatusCode.Cancelled, "cancelled by the client"));
  }

  /** Every response message, after an OK status. */
  async collect(): Promise<Uint8Array[]> {
    const out: Uint8Array[] = [];
    for await (const m of this) out.push(m);
    return out;
  }

  /** The single response of a unary or client-streaming call (empty if none). */
  async response(): Promise<Uint8Array> {
    const all = await this.collect();
    return all[0] ?? new Uint8Array(0);
  }

  async *[Symbol.asyncIterator](): AsyncIterator<Uint8Array> {
    const reader = this.responses.getReader();
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return;
        yield value;
      }
    } finally {
      reader.releaseLock();
    }
  }

  /** Bytes queued for the reader beyond the high-water mark (transport use). */
  get overfill(): number {
    return this.done ? 0 : -(this.controller.desiredSize ?? 0);
  }

  /** Resolves when the reader wants more (transport use: per-stream backpressure). */
  readyForMore(): Promise<void> {
    if (this.done || (this.controller.desiredSize ?? 0) > 0) return Promise.resolve();
    return new Promise((res) => {
      this.pullWaiter = res;
    });
  }

  /** Cap on one response message. */
  get maxMessageBytes(): number {
    return this.opts.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
  }

  get isDone(): boolean {
    return this.done;
  }

  /** One inbound mux frame for this call (transport use). */
  onFrame(type: number, end: boolean, payload: Uint8Array): void {
    if (this.done) return;
    try {
      this.route(type, end, payload);
    } catch (e) {
      this.abort(asGrpcError(e));
    }
  }

  /** The transport lost the call (connection or stream gone). */
  fail(err: GrpcError): void {
    if (this.done) return;
    this.finish();
    this.controller.error(err);
    this.rejectTrailers(err);
  }

  private route(type: number, end: boolean, payload: Uint8Array): void {
    if (type === MUX_RST) {
      throw new GrpcError(StatusCode.Unavailable, "stream reset by the server");
    }
    if (type === MUX_HEADERS && this.leading === undefined) {
      const section = decodeHeaderList(payload);
      if (hasHeader(section, "grpc-status")) return this.complete(section);
      if (!hasHeader(section, ":status", "200")) {
        throw new GrpcError(StatusCode.Unknown, "non-200 response");
      }
      this.leading = section;
    } else if (type === MUX_HEADERS || type === MUX_TRAILERS) {
      return this.complete(decodeHeaderList(payload));
    } else if (type === MUX_DATA) {
      if (this.leading === undefined) {
        throw new GrpcError(StatusCode.Internal, "response data before headers");
      }
      for (const m of this.decoder.push(payload)) this.controller.enqueue(m);
    }
    if (end) throw new GrpcError(StatusCode.Internal, "response ended without a status");
  }

  private complete(section: Metadata): void {
    const st = parseStatus(section);
    if (st.code !== StatusCode.Ok) {
      return this.fail(new GrpcError(st.code, st.message, st.trailers));
    }
    if (this.decoder.pendingBytes > 0) {
      throw new GrpcError(StatusCode.Internal, "truncated response message");
    }
    this.finish();
    this.controller.close();
    this.resolveTrailers(st.trailers);
  }

  /** Abandon the call with `err`, resetting it on the wire. */
  abort(err: GrpcError): void {
    if (this.done) return;
    this.sink.then((s) => s.reset()).catch(() => {});
    this.fail(err);
  }

  private finish(): void {
    this.done = true;
    this.settleWrites();
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.opts.signal?.removeEventListener("abort", this.onAbort);
    this.pullWaiter?.();
    this.pullWaiter = undefined;
    this.sink.then((s) => s.release()).catch(() => {});
  }

  private checkSendOpen(): void {
    if (this.sendClosed) throw new GrpcError(StatusCode.FailedPrecondition, "request stream closed");
  }

  private enqueueWrite(type: number, end: boolean, payload: Uint8Array): Promise<void> {
    const next = this.writeChain.then(async () => {
      if (this.done) throw this.doneError();
      const sink = await this.sink;
      try {
        // a write blocked on flow control must still settle once the call ends
        await Promise.race([sink.write(type, end, payload), this.ended]);
      } catch (e) {
        // a finished call tears its stream down; late write errors are moot
        if (!this.done) throw asGrpcError(e);
      }
    });
    this.writeChain = next.catch(() => {});
    return next;
  }

  private doneError(): GrpcError {
    return new GrpcError(StatusCode.Cancelled, "call already finished");
  }
}

export function asGrpcError(e: unknown): GrpcError {
  if (e instanceof GrpcError) return e;
  if (e instanceof MuxError) return new GrpcError(StatusCode.Internal, e.message);
  return new GrpcError(StatusCode.Unavailable, e instanceof Error ? e.message : String(e));
}
