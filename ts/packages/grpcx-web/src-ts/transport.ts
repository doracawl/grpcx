import type { Call, CallSink } from "./call.js";

export type TransportKind = "webtransport" | "websocket";

/** A connection that carries calls. */
export interface Transport {
  readonly kind: TransportKind;
  /** `:authority` sent with every call. */
  readonly authority: string;
  /** Bind `call` to a new stream; the sink carries its outbound frames. */
  open(call: Call): Promise<CallSink>;
  /** Close the connection; every open call fails with UNAVAILABLE. */
  close(): void;
  /** Settles when the connection is gone. */
  readonly closed: Promise<void>;
}
