/** gRPC status codes; numeric values match the gRPC spec. */
export const StatusCode = {
  Ok: 0,
  Cancelled: 1,
  Unknown: 2,
  InvalidArgument: 3,
  DeadlineExceeded: 4,
  NotFound: 5,
  AlreadyExists: 6,
  PermissionDenied: 7,
  ResourceExhausted: 8,
  FailedPrecondition: 9,
  Aborted: 10,
  OutOfRange: 11,
  Unimplemented: 12,
  Internal: 13,
  Unavailable: 14,
  DataLoss: 15,
  Unauthenticated: 16,
} as const;

export type StatusCode = (typeof StatusCode)[keyof typeof StatusCode];

/** Ordered `(name, value)` pairs; names are lowercase ASCII. */
export type Metadata = Array<[string, Uint8Array]>;

/** A call that ended with a non-OK status, or failed locally. */
export class GrpcError extends Error {
  constructor(
    readonly code: StatusCode,
    message: string,
    readonly trailers: Metadata = [],
  ) {
    super(message);
    this.name = "GrpcError";
  }
}

const utf8 = new TextEncoder();

/** Build metadata from string values. */
export function metadata(entries: Record<string, string>): Metadata {
  return Object.entries(entries).map(([k, v]) => [k, utf8.encode(v)]);
}
