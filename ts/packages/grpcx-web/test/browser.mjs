// Drives test/page.html in a headless browser through Playwright.
// env: WS_PORT (web_test_server's ws-mux port), optional WT_URL and
// WT_CERT_SHA256 (hex), PW_TOOLS (directory where `playwright` is installed),
// BROWSER (chromium, the default, or webkit or firefox).

import { createRequire } from "node:module";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";

const engines = createRequire(join(process.env.PW_TOOLS, "/"))("playwright");
const engine = engines[process.env.BROWSER ?? "chromium"];
if (!engine) throw new Error(`unknown BROWSER ${process.env.BROWSER}`);
const root = join(import.meta.dirname, "..");
const types = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript" };

const http = createServer(async (req, res) => {
  const path = normalize(join(root, new URL(req.url, "http://x").pathname));
  if (!path.startsWith(root)) return res.writeHead(403).end();
  try {
    const body = await readFile(path);
    res.writeHead(200, { "content-type": types[extname(path)] ?? "application/octet-stream" }).end(body);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((r) => http.listen(0, "127.0.0.1", r));
const origin = `http://127.0.0.1:${http.address().port}`;
const wsUrl = `ws://127.0.0.1:${process.env.WS_PORT}/grpcx-ws-mux`;

const cases = [
  { label: "websocket/stream", kind: "websocket", api: "stream", url: wsUrl },
  { label: "websocket/classic", kind: "websocket", api: "classic", url: wsUrl },
];
if (process.env.WT_URL) {
  cases.push({ label: "webtransport", kind: "webtransport", url: process.env.WT_URL, certSha256: process.env.WT_CERT_SHA256 });
} else {
  console.log("# webtransport: not run (no WT_URL: no grpcx WebTransport server given)");
}

const browser = await engine.launch();
let failed = 0;
try {
  const page = await browser.newPage();
  page.on("console", (m) => console.log(`# console: ${m.text()}`));
  await page.goto(`${origin}/test/page.html`);
  await page.waitForFunction(() => window.suiteReady === true);
  console.log(`# ${engine.name()} ${browser.version()}`);
  const hasWt = await page.evaluate(() => typeof WebTransport === "function");
  for (const c of cases) {
    if (c.kind === "webtransport" && !hasWt) {
      failed++;
      console.log(`not ok ${c.label} connect: this browser has no WebTransport`);
      continue;
    }
    let out;
    try {
      out = await page.evaluate((cfg) => window.runCase(cfg), c);
    } catch (e) {
      failed++;
      console.log(`not ok ${c.label} connect: ${e.message}`);
      continue;
    }
    for (const r of out.results) {
      if (!r.ok) failed++;
      console.log(`${r.ok ? "ok" : "not ok"} ${c.label} ${r.name} (${r.ms} ms)${r.ok ? "" : `\n# ${r.error}`}`);
    }
    const pass = out.results.filter((r) => r.ok).length;
    console.log(`# ${c.label} (api ${out.api}): ${pass}/${out.results.length} passed`);
  }
  const fb = await page.evaluate((u) => window.runFallback(u), wsUrl);
  const fbOk = fb.kind === "websocket" && fb.echo === "fb";
  if (!fbOk) failed++;
  console.log(`${fbOk ? "ok" : "not ok"} connect() falls back to websocket (${JSON.stringify(fb)})`);
} finally {
  await browser.close();
  http.close();
}
console.log(failed === 0 ? "# browser: all passed" : `# browser: ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
