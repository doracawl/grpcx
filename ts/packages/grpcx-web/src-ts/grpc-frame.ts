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

/**
 * Splits a byte stream into length-prefixed units. Each body is allocated
 * once at its declared length and filled in place, so input arriving in
 * small chunks is copied once.
 */
export class FrameReader {
  private readonly head: Uint8Array;
  private headFill = 0;
  private body: Uint8Array | undefined;
  private bodyFill = 0;

  /** `bodyLen` reads (and validates) the body length from a full header. */
  constructor(
    private readonly headLen: number,
    private readonly bodyLen: (head: DataView) => number,
  ) {
    this.head = new Uint8Array(headLen);
  }

  get pendingBytes(): number {
    return this.headFill + this.bodyFill;
  }

  push(chunk: Uint8Array): Uint8Array[] {
    const out: Uint8Array[] = [];
    let off = 0;
    while (off < chunk.length) {
      if (this.body === undefined) {
        const n = Math.min(this.headLen - this.headFill, chunk.length - off);
        this.head.set(chunk.subarray(off, off + n), this.headFill);
        this.headFill += n;
        off += n;
        if (this.headFill < this.headLen) break;
        this.body = new Uint8Array(this.bodyLen(new DataView(this.head.buffer)));
      }
      const n = Math.min(this.body.length - this.bodyFill, chunk.length - off);
      this.body.set(chunk.subarray(off, off + n), this.bodyFill);
      this.bodyFill += n;
      off += n;
      if (this.bodyFill === this.body.length) {
        out.push(this.body);
        this.body = undefined;
        this.headFill = 0;
        this.bodyFill = 0;
      }
    }
    return out;
  }
}

/**
 * Incremental decoder for a stream of length-prefixed gRPC messages.
 * Truncation is pending, never an error; a bad flag or a declared length
 * over the cap is.
 */
export class MessageDecoder extends FrameReader {
  constructor(maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES) {
    super(FRAME_HEADER_LEN, (head) => {
      const flag = head.getUint8(0);
      if (flag === 1) {
        throw new GrpcError(StatusCode.Internal, "unexpected compressed response");
      }
      if (flag !== 0) {
        throw new GrpcError(StatusCode.Internal, "invalid gRPC compressed-flag");
      }
      const len = head.getUint32(1);
      if (len > maxMessageBytes) {
        throw new GrpcError(StatusCode.ResourceExhausted, `message of ${len} bytes exceeds the cap`);
      }
      return len;
    });
  }
}
