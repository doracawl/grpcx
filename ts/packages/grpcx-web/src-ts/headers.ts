// the request header list is byte-identical with the rust
// `encode_request_headers`; trailer parsing follows `parse_trailers`, except
// that the response's own `:status` and `content-type` (present in a
// trailers-only section) are not passed on as trailing metadata

import { GrpcError, type Metadata, StatusCode } from "./status.js";

export const CONTENT_TYPE_GRPC = "application/grpc+proto";
export const USER_AGENT = "grpcx-web/0.1.0";

const utf8 = new TextEncoder();
const utf8Lossy = new TextDecoder();

/** Pseudo-headers first, then the fixed gRPC headers, then `metadata`. */
export function buildRequestHeaders(
  service: string,
  method: string,
  authority: string,
  metadata: Metadata,
  userAgent: string = USER_AGENT,
): Metadata {
  return [
    [":method", utf8.encode("POST")],
    [":scheme", utf8.encode("https")],
    [":path", utf8.encode(`/${service}/${method}`)],
    [":authority", utf8.encode(authority)],
    ["content-type", utf8.encode(CONTENT_TYPE_GRPC)],
    ["te", utf8.encode("trailers")],
    ["user-agent", utf8.encode(userAgent)],
    ...metadata,
  ];
}

/** `grpc-timeout` value for a deadline, finest unit that fits 8 digits. */
export function encodeTimeout(ms: number): string {
  const max = 99_999_999;
  const nanos = Math.max(0, Math.floor(ms * 1_000_000));
  const units: Array<[number, string]> = [
    [1, "n"],
    [1_000, "u"],
    [1_000_000, "m"],
    [1_000_000_000, "S"],
    [60_000_000_000, "M"],
  ];
  for (const [div, suffix] of units) {
    const v = Math.floor(nanos / div);
    if (v <= max) return `${v}${suffix}`;
  }
  return `${Math.min(max, Math.floor(nanos / 3_600_000_000_000))}H`;
}

function hexVal(b: number | undefined): number | undefined {
  if (b === undefined) return undefined;
  if (b >= 0x30 && b <= 0x39) return b - 0x30;
  if (b >= 0x41 && b <= 0x46) return b - 0x41 + 10;
  if (b >= 0x61 && b <= 0x66) return b - 0x61 + 10;
  return undefined;
}

/** `grpc-message` decoding; a malformed escape passes through. */
export function percentDecode(raw: Uint8Array): string {
  const out: number[] = [];
  for (let i = 0; i < raw.length; i++) {
    const b = raw[i] as number;
    if (b === 0x25) {
      const hi = hexVal(raw[i + 1]);
      const lo = hexVal(raw[i + 2]);
      if (hi !== undefined && lo !== undefined) {
        out.push((hi << 4) | lo);
        i += 2;
        continue;
      }
    }
    out.push(b);
  }
  return utf8Lossy.decode(new Uint8Array(out));
}

export interface ParsedStatus {
  code: StatusCode;
  message: string;
  trailers: Metadata;
}

/** Final status plus the application's trailing metadata. */
export function parseStatus(section: Metadata): ParsedStatus {
  let code: StatusCode | undefined;
  let message = "";
  const trailers: Metadata = [];
  for (const [name, value] of section) {
    if (name === "grpc-status") {
      const text = utf8Lossy.decode(value);
      const n = /^\+?[0-9]+$/.test(text) ? Number(text) : NaN;
      if (!(n >= 0 && n <= 16)) {
        throw new GrpcError(StatusCode.Internal, "grpc-status out of range");
      }
      code = n as StatusCode;
    } else if (name === "grpc-message") {
      message = percentDecode(value);
    } else if (name !== ":status" && name !== "content-type") {
      trailers.push([name, value]);
    }
  }
  if (code === undefined) {
    throw new GrpcError(StatusCode.Internal, "missing grpc-status trailer");
  }
  return { code, message, trailers };
}

export function hasHeader(section: Metadata, name: string, value?: string): boolean {
  return section.some(
    ([n, v]) => n === name && (value === undefined || utf8Lossy.decode(v) === value),
  );
}
