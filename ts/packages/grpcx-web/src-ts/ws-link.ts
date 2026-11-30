// the two browser WebSocket apis behind one message link; each carries one
// mux frame per binary message

import { GrpcError, StatusCode } from "./status.js";

export interface LinkEvents {
  message(bytes: Uint8Array): void;
  closed(err: GrpcError): void;
}

export interface MessageLink {
  /** Queue one binary message; resolves when the link can take more. */
  send(bytes: Uint8Array): Promise<void>;
  /** Bytes queued by the browser but not yet on the wire (classic api only). */
  bufferedAmount(): number;
  close(): void;
}

const gone = () => new GrpcError(StatusCode.Unavailable, "websocket closed");

interface WebSocketStreamLike {
  opened: Promise<{ readable: ReadableStream<ArrayBuffer | string>; writable: WritableStream<Uint8Array> }>;
  closed: Promise<unknown>;
  close(): void;
}
type WebSocketStreamCtor = new (url: string) => WebSocketStreamLike;

export function webSocketStreamCtor(): WebSocketStreamCtor | undefined {
  return (globalThis as { WebSocketStream?: WebSocketStreamCtor }).WebSocketStream;
}

/** WebSocketStream: real writer readiness, so sends wait on the socket. */
export async function openStreamLink(url: string, ev: LinkEvents): Promise<MessageLink> {
  const Ctor = webSocketStreamCtor();
  if (Ctor === undefined) throw new GrpcError(StatusCode.Unavailable, "WebSocketStream unsupported");
  const wss = new Ctor(url);
  const { readable, writable } = await wss.opened.catch(() => {
    throw new GrpcError(StatusCode.Unavailable, "websocket connect failed");
  });
  const writer = writable.getWriter();
  const reader = readable.getReader();
  let open = true;
  const shut = (err: GrpcError) => {
    if (!open) return;
    open = false;
    ev.closed(err);
  };
  void (async () => {
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (typeof value === "string") {
          shut(new GrpcError(StatusCode.Internal, "ws-mux: text message"));
          wss.close();
          return;
        }
        ev.message(new Uint8Array(value));
      }
    } catch {
      // the close below reports it
    }
    shut(gone());
  })();
  return {
    async send(bytes) {
      if (!open) throw gone();
      await writer.ready;
      writer.write(bytes).catch(() => shut(gone()));
    },
    bufferedAmount: () => 0,
    close() {
      wss.close();
      shut(gone());
    },
  };
}

/**
 * Classic WebSocket. It has no drain event, so a send that leaves more than
 * `highWaterMark` bytes queued polls `bufferedAmount` until it falls below;
 * nothing runs while the socket keeps up.
 */
export async function openClassicLink(
  url: string,
  ev: LinkEvents,
  highWaterMark: number,
): Promise<MessageLink> {
  const ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  await new Promise<void>((res, rej) => {
    ws.onopen = () => res();
    ws.onerror = () => rej(new GrpcError(StatusCode.Unavailable, "websocket connect failed"));
  });
  let open = true;
  const shut = (err: GrpcError) => {
    if (!open) return;
    open = false;
    ev.closed(err);
  };
  ws.onmessage = (m: MessageEvent) => {
    if (typeof m.data === "string") {
      shut(new GrpcError(StatusCode.Internal, "ws-mux: text message"));
      ws.close();
      return;
    }
    ev.message(new Uint8Array(m.data as ArrayBuffer));
  };
  ws.onclose = () => shut(gone());
  ws.onerror = () => shut(gone());
  const drain = () =>
    new Promise<void>((res, rej) => {
      const tick = () => {
        if (!open) return rej(gone());
        if (ws.bufferedAmount <= highWaterMark) return res();
        setTimeout(tick, 4);
      };
      tick();
    });
  return {
    async send(bytes) {
      if (!open) throw gone();
      ws.send(bytes);
      if (ws.bufferedAmount > highWaterMark) await drain();
    },
    bufferedAmount: () => ws.bufferedAmount,
    close() {
      ws.close();
      shut(gone());
    },
  };
}
