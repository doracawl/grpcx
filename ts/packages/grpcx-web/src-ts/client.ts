import { Call, type CallOptions, type CallSink } from "./call.js";
import { buildRequestHeaders, encodeTimeout } from "./headers.js";
import { GrpcError, StatusCode } from "./status.js";
import type { Transport, TransportKind } from "./transport.js";
import { type WebSocketOptions, WebSocketTransport } from "./ws-transport.js";
import { type WebTransportOptions, WebTransportTransport } from "./wt-transport.js";

const utf8 = new TextEncoder();

export interface ConnectOptions {
  /** Tried first when given and the browser has WebTransport. */
  webTransport?: WebTransportOptions;
  /** The fallback. */
  webSocket?: WebSocketOptions;
}

/** Connect over WebTransport when possible, else over WebSocket. */
export async function connect(opts: ConnectOptions): Promise<Client> {
  const failures: string[] = [];
  if (opts.webTransport !== undefined) {
    try {
      return new Client(await WebTransportTransport.connect(opts.webTransport));
    } catch (e) {
      failures.push(e instanceof Error ? e.message : String(e));
    }
  }
  if (opts.webSocket !== undefined) {
    try {
      return new Client(await WebSocketTransport.connect(opts.webSocket));
    } catch (e) {
      failures.push(e instanceof Error ? e.message : String(e));
    }
  }
  throw new GrpcError(StatusCode.Unavailable, `no transport connected: ${failures.join("; ")}`);
}

/** Issues calls over one transport. */
export class Client {
  constructor(readonly transport: Transport) {}

  get kind(): TransportKind {
    return this.transport.kind;
  }

  /**
   * Start a call of any shape. Send with `send`, end the request stream with
   * `closeSend`, read with `for await` or `collect`, final metadata from `trailers`.
   */
  call(service: string, method: string, opts: CallOptions = {}): Call {
    if (opts.maxMessageBytes !== undefined && !(opts.maxMessageBytes >= 0)) {
      throw new GrpcError(StatusCode.InvalidArgument, `invalid maxMessageBytes ${opts.maxMessageBytes}`);
    }
    const md = [...(opts.metadata ?? [])];
    if (opts.timeoutMs !== undefined) {
      if (!(opts.timeoutMs >= 0)) {
        throw new GrpcError(StatusCode.InvalidArgument, `invalid timeoutMs ${opts.timeoutMs}`);
      }
      md.push(["grpc-timeout", utf8.encode(encodeTimeout(opts.timeoutMs))]);
    }
    const headers = buildRequestHeaders(service, method, this.transport.authority, md);
    let bind!: (call: Call) => void;
    const sink = new Promise<CallSink>((res, rej) => {
      bind = (call) => this.transport.open(call).then(res, rej);
    });
    const call = new Call(sink, headers, opts);
    bind(call);
    return call;
  }

  /** One request, one response. */
  async unary(service: string, method: string, request: Uint8Array, opts?: CallOptions): Promise<Uint8Array> {
    const call = this.call(service, method, opts);
    call.closeSend(request).catch(() => {});
    return call.response();
  }

  /** One request, a stream of responses. */
  serverStreaming(service: string, method: string, request: Uint8Array, opts?: CallOptions): Call {
    const call = this.call(service, method, opts);
    call.closeSend(request).catch(() => {});
    return call;
  }

  /** A stream of requests, one response: send, `closeSend()`, then `response()`. */
  clientStreaming(service: string, method: string, opts?: CallOptions): Call {
    return this.call(service, method, opts);
  }

  /** Both directions streaming. */
  bidi(service: string, method: string, opts?: CallOptions): Call {
    return this.call(service, method, opts);
  }

  close(): void {
    this.transport.close();
  }
}
