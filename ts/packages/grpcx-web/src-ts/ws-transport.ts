// grpcx/ws-mux over the browser's WebSocket: one connection, odd client
// stream ids, one mux frame per binary message

import type { Call, CallSink } from "./call.js";
import {
  decodeMuxFrame,
  encodeMuxFrame,
  MUX_PING,
  MUX_PONG,
  MUX_RST,
  MuxError,
} from "./mux.js";
import { GrpcError, StatusCode } from "./status.js";
import type { Transport } from "./transport.js";
import { type MessageLink, openClassicLink, openStreamLink, webSocketStreamCtor } from "./ws-link.js";

export interface WebSocketOptions {
  /** `ws://` or `wss://` url; the grpcx server answers on `/grpcx-ws-mux`. */
  url: string;
  /** `:authority` for every call (default: the url's host). */
  authority?: string;
  /** `stream` = WebSocketStream, `classic` = WebSocket, `auto` prefers stream. */
  api?: "auto" | "stream" | "classic";
  /** Classic api: queued bytes above which sends wait (default 1 MiB). */
  sendHighWaterMark?: number;
  /**
   * Unread response bytes one call may hold beyond its high-water mark.
   * ws-mux has no per-stream flow control, so a call over this fails with
   * RESOURCE_EXHAUSTED instead of stalling every other call (default 8 MiB).
   */
  maxOverfill?: number;
}

const EMPTY = new Uint8Array(0);
const MAX_STREAM_ID = 0x7fff_ffff;

export class WebSocketTransport implements Transport {
  readonly kind = "websocket" as const;
  readonly closed: Promise<void>;
  private link!: MessageLink;
  private readonly calls = new Map<number, Call>();
  private nextId = 1;
  private dead: GrpcError | undefined;
  private markClosed!: () => void;

  private constructor(
    readonly authority: string,
    readonly api: "stream" | "classic",
    private readonly maxOverfill: number,
  ) {
    this.closed = new Promise((res) => {
      this.markClosed = res;
    });
  }

  static async connect(opts: WebSocketOptions): Promise<WebSocketTransport> {
    const want = opts.api ?? "auto";
    const api = want === "auto" ? (webSocketStreamCtor() ? "stream" : "classic") : want;
    const t = new WebSocketTransport(
      opts.authority ?? new URL(opts.url).host,
      api,
      opts.maxOverfill ?? 8 * 1024 * 1024,
    );
    const ev = { message: (b: Uint8Array) => t.onMessage(b), closed: (e: GrpcError) => t.die(e) };
    t.link =
      api === "stream"
        ? await openStreamLink(opts.url, ev)
        : await openClassicLink(opts.url, ev, opts.sendHighWaterMark ?? 1024 * 1024);
    return t;
  }

  async open(call: Call): Promise<CallSink> {
    if (this.dead) throw this.dead;
    if (this.nextId > MAX_STREAM_ID) {
      throw new GrpcError(StatusCode.Unavailable, "ws-mux: stream ids exhausted");
    }
    const sid = this.nextId;
    this.nextId += 2;
    this.calls.set(sid, call);
    return {
      write: (type, end, payload) => this.link.send(encodeMuxFrame(sid, type, end, payload)),
      reset: () => {
        if (!this.dead) this.link.send(encodeMuxFrame(sid, MUX_RST, false, EMPTY)).catch(() => {});
      },
      release: () => {
        this.calls.delete(sid);
      },
    };
  }

  /** Bytes the browser has queued but not sent (classic api; 0 otherwise). */
  bufferedAmount(): number {
    return this.link.bufferedAmount();
  }

  close(): void {
    this.link.close();
  }

  private onMessage(bytes: Uint8Array): void {
    let f;
    try {
      f = decodeMuxFrame(bytes);
    } catch (e) {
      this.link.close();
      this.die(new GrpcError(StatusCode.Internal, (e as MuxError).message));
      return;
    }
    if (f.type === MUX_PING) {
      this.link.send(encodeMuxFrame(0, MUX_PONG, false, f.payload)).catch(() => {});
      return;
    }
    if (f.type === MUX_PONG) return;
    const call = this.calls.get(f.streamId);
    if (call === undefined) return;
    call.onFrame(f.type, f.end, f.payload);
    if (call.overfill > this.maxOverfill) {
      call.abort(new GrpcError(StatusCode.ResourceExhausted, "response not read fast enough"));
    }
  }

  private die(err: GrpcError): void {
    if (this.dead) return;
    this.dead = err;
    for (const c of [...this.calls.values()]) c.fail(err);
    this.calls.clear();
    this.markClosed();
  }
}
