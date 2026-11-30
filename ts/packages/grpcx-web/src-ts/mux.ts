// the grpcx mux grammar: `stream-id u32-BE | type|flags u8 | payload`,
// one frame per WebSocket binary message (ws-mux) or per
// `u32-BE length || frame` record (tcp-mux shell, used on WebTransport streams)

import type { Metadata } from "./status.js";

export const MUX_HEADERS = 0x01;
export const MUX_DATA = 0x02;
export const MUX_TRAILERS = 0x03;
export const MUX_PING = 0x04;
export const MUX_PONG = 0x05;
export const MUX_RST = 0x06;
export const MUX_END_STREAM = 0x80;

/** Records above this declared length are a peer violation. */
export const MAX_RECORD = 64 * 1024 * 1024;

export interface MuxFrame {
  streamId: number;
  type: number;
  end: boolean;
  payload: Uint8Array;
}

export class MuxError extends Error {
  override name = "MuxError";
}

export function encodeMuxFrame(
  streamId: number,
  type: number,
  end: boolean,
  payload: Uint8Array,
): Uint8Array {
  const out = new Uint8Array(5 + payload.length);
  new DataView(out.buffer).setUint32(0, streamId);
  out[4] = type | (end ? MUX_END_STREAM : 0);
  out.set(payload, 5);
  return out;
}

export function decodeMuxFrame(msg: Uint8Array): MuxFrame {
  if (msg.length < 5) throw new MuxError("mux: short frame");
  const streamId = new DataView(msg.buffer, msg.byteOffset, msg.byteLength).getUint32(0);
  const flags = msg[4] as number;
  const type = flags & 0x7f;
  const end = (flags & MUX_END_STREAM) !== 0;
  const payload = msg.subarray(5);
  if (type === MUX_PING || type === MUX_PONG) {
    if (streamId !== 0) throw new MuxError("mux: ping/pong on a stream id");
    return { streamId, type, end, payload };
  }
  if (streamId === 0) throw new MuxError("mux: stream id 0 is reserved");
  if (type !== MUX_HEADERS && type !== MUX_DATA && type !== MUX_TRAILERS && type !== MUX_RST) {
    throw new MuxError("mux: unknown frame type");
  }
  return { streamId, type, end, payload };
}

const utf8 = new TextEncoder();
const utf8Strict = new TextDecoder("utf-8", { fatal: true });

/** `u16-BE name-len, name, u16-BE value-len, value` per entry. */
export function encodeHeaderList(md: Metadata): Uint8Array {
  const parts: Uint8Array[] = [];
  let total = 0;
  for (const [name, value] of md) {
    const n = utf8.encode(name);
    if (n.length > 0xffff || value.length > 0xffff) {
      throw new RangeError("mux header name or value exceeds 65535 bytes");
    }
    parts.push(n, value);
    total += 4 + n.length + value.length;
  }
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let off = 0;
  for (let i = 0; i < parts.length; i += 2) {
    for (const p of [parts[i], parts[i + 1]] as Uint8Array[]) {
      view.setUint16(off, p.length);
      out.set(p, off + 2);
      off += 2 + p.length;
    }
  }
  return out;
}

export function decodeHeaderList(bytes: Uint8Array): Metadata {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const out: Metadata = [];
  let off = 0;
  while (off < bytes.length) {
    if (bytes.length - off < 2) throw new MuxError("mux: truncated header list");
    const nl = view.getUint16(off);
    if (bytes.length - off < 4 + nl) throw new MuxError("mux: truncated header list");
    let name: string;
    try {
      name = utf8Strict.decode(bytes.subarray(off + 2, off + 2 + nl));
    } catch {
      throw new MuxError("mux: non-UTF-8 header name");
    }
    const vl = view.getUint16(off + 2 + nl);
    if (bytes.length - off < 4 + nl + vl) throw new MuxError("mux: truncated header list");
    out.push([name, bytes.slice(off + 4 + nl, off + 4 + nl + vl)]);
    off += 4 + nl + vl;
  }
  return out;
}

/** Wrap one mux frame as a tcp-mux record. */
export function encodeRecord(frame: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + frame.length);
  new DataView(out.buffer).setUint32(0, frame.length);
  out.set(frame, 4);
  return out;
}

/** Split a byte stream into tcp-mux records (mux frames). */
export class RecordDecoder {
  private pending: Uint8Array = new Uint8Array(0);

  push(chunk: Uint8Array): Uint8Array[] {
    let buf = chunk;
    if (this.pending.length > 0) {
      buf = new Uint8Array(this.pending.length + chunk.length);
      buf.set(this.pending, 0);
      buf.set(chunk, this.pending.length);
    }
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const out: Uint8Array[] = [];
    let off = 0;
    while (buf.length - off >= 4) {
      const len = view.getUint32(off);
      if (len > MAX_RECORD) throw new MuxError("tcp-mux: record exceeds size cap");
      if (buf.length - off - 4 < len) break;
      out.push(buf.slice(off + 4, off + 4 + len));
      off += 4 + len;
    }
    this.pending = off === buf.length ? new Uint8Array(0) : buf.slice(off);
    return out;
  }
}
