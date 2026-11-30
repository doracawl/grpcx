// The WebTransport mapping (one stream per call, tcp-mux records on it) run
// by the real WebTransportTransport, with each stream carried by its own TCP
// connection to web_test_server's tcp-mux listener. Everything above the
// stream is the code the browser runs. env: TCP_PORT.

import * as net from "node:net";
import { once } from "node:events";
import { Readable } from "node:stream";

import { Client, WebTransportTransport } from "../lib/index.js";
import { runSuite } from "./suite.mjs";

const port = Number(process.env.TCP_PORT);
const sockets = new Set();
const session = {
  async createBidirectionalStream() {
    const sock = net.connect(port, "127.0.0.1");
    await once(sock, "connect");
    sockets.add(sock);
    sock.on("close", () => sockets.delete(sock));
    // tcp-mux has no half-close: the server drops a connection at EOF, so
    // the request side's close (a FIN on WebTransport) is not passed on;
    // the socket goes when the reader cancels
    const writable = new WritableStream(
      {
        write: (chunk) => new Promise((res) => (sock.write(chunk) ? res() : sock.once("drain", res))),
        close() {},
        abort: () => sock.destroy(),
      },
      new ByteLengthQueuingStrategy({ highWaterMark: 256 * 1024 }),
    );
    return { readable: Readable.toWeb(sock), writable };
  },
  closed: new Promise(() => {}),
  close() {
    for (const s of sockets) s.destroy();
  },
};

const t = WebTransportTransport.over(session, "127.0.0.1");
const results = await runSuite(new Client(t), t);
t.close();
let failed = 0;
for (const r of results) {
  if (!r.ok) failed++;
  console.log(`${r.ok ? "ok" : "not ok"} wt-mapping/tcp ${r.name} (${r.ms} ms)${r.ok ? "" : `\n# ${r.error}`}`);
}
console.log(`# wt-mapping/tcp: ${results.length - failed}/${results.length} passed`);
process.exit(failed === 0 ? 0 : 1);
