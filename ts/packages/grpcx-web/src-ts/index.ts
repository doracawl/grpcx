/**
 * `@grpcx/web` — gRPC from the browser to a grpcx server.
 *
 * Transports: the browser's WebTransport (one bidirectional stream per
 * call), and a WebSocket fallback speaking grpcx/ws-mux. No runtime
 * dependencies.
 */

export { Call, type CallOptions, type CallSink } from "./call.js";
export { Client, connect, type ConnectOptions } from "./client.js";
export { encodeMessage, MessageDecoder, FRAME_HEADER_LEN } from "./grpc-frame.js";
export {
  buildRequestHeaders,
  CONTENT_TYPE_GRPC,
  encodeTimeout,
  parseStatus,
  percentDecode,
  USER_AGENT,
} from "./headers.js";
export {
  decodeHeaderList,
  decodeMuxFrame,
  encodeHeaderList,
  encodeMuxFrame,
  encodeRecord,
  MUX_DATA,
  MUX_END_STREAM,
  MUX_HEADERS,
  MUX_PING,
  MUX_PONG,
  MUX_RST,
  MUX_TRAILERS,
  type MuxFrame,
  MuxError,
  RecordDecoder,
} from "./mux.js";
export { GrpcError, type Metadata, metadata, StatusCode } from "./status.js";
export type { Transport, TransportKind } from "./transport.js";
export { type WebSocketOptions, WebSocketTransport } from "./ws-transport.js";
export {
  type WebTransportOptions,
  type WebTransportSession,
  WebTransportTransport,
} from "./wt-transport.js";
