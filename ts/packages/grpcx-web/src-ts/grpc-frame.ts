import { GrpcError, StatusCode } from "./status.js";

/** Flag byte + 4-byte big-endian length. */
export const FRAME_HEADER_LEN = 5;

/** Default cap on one received message. */
export const DEFAULT_MAX_MESSAGE_BYTES = 4 * 1024 * 1024;

/** Frame one uncompressed gRPC message. */
export function encodeMessage(payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(FRAME_HEADER_LEN + payload.length);
  new DataView(out.buffer).setUint32(1, payload.length);
  out.set(payload, FRAME_HEADER_LEN);
  return out;
}

export function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/**
 * Incremental decoder for a stream of length-prefixed
 * messages. Truncation is pending, never an error; a bad
 * flag or an oversized declared length is.
 */
export class MessageDecoder {
  private pending: Uint8Array = new Uint8Array(0);

  constructor(private readonly maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES) {}

  get pendingBytes(): number {
    return this.pending.length;
  }

  push(chunk: Uint8Array): Uint8Array[] {
    const buf = concatBytes(this.pending, chunk);
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const out: Uint8Array[] = [];
    let off = 0;
    while (buf.length - off >= FRAME_HEADER_LEN) {
      const flag = buf[off];
      if (flag === 1) {
        throw new GrpcError(StatusCode.Internal, "unexpected compressed response");
      }
      if (flag !== 0) {
        throw new GrpcError(StatusCode.Internal, "invalid gRPC compressed-flag");
      }
      const len = view.getUint32(off + 1);
      if (len > this.maxMessageBytes) {
        throw new GrpcError(StatusCode.ResourceExhausted, `message of ${len} bytes exceeds the cap`);
      }
      if (buf.length - off - FRAME_HEADER_LEN < len) break;
      out.push(buf.slice(off + FRAME_HEADER_LEN, off + FRAME_HEADER_LEN + len));
      off += FRAME_HEADER_LEN + len;
    }
    this.pending = off === buf.length ? new Uint8Array(0) : buf.slice(off);
    return out;
  }
}
