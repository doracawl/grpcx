// Browser side of wt-soak.sh: node wt-soak.mjs <url> <cert-sha256-hex> <seconds>
import { createRequire } from 'node:module';
import { join } from 'node:path';
import http from 'node:http';
const { chromium } = createRequire(join(process.env.PW_TOOLS, '/'))('playwright-core');
const [url, hash, secs] = process.argv.slice(2);
const srv = http.createServer((q, r) => { r.writeHead(200, { 'content-type': 'text/html' }); r.end('<!doctype html><title>t</title>'); });
await new Promise(ok => srv.listen(0, '127.0.0.1', ok));
const browser = await chromium.launch();
const page = await browser.newPage();
page.on('console', m => console.log('page:', m.text()));
await page.goto(`http://127.0.0.1:${srv.address().port}/`);
const res = await page.evaluate(async ([url, hash, secs]) => {
  const bytes = new Uint8Array(hash.match(/../g).map(h => parseInt(h, 16)));
  const wt = new WebTransport(url, { serverCertificateHashes: [{ algorithm: 'sha-256', value: bytes }] });
  await wt.ready;
  const end = Date.now() + secs * 1000;
  const st = { c2s: 0, c2sBad: 0, s2c: 0, errors: [] };
  const readAll = async (readable) => {
    const r = readable.getReader(); const parts = []; let n = 0;
    for (;;) { const { value, done } = await r.read(); if (done) break; parts.push(value); n += value.length; }
    const out = new Uint8Array(n); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out;
  };
  // client-opened streams: write a random 4 KiB, read the echo back
  const clientLoop = async () => {
    while (Date.now() < end) {
      const s = await wt.createBidirectionalStream();
      const data = crypto.getRandomValues(new Uint8Array(4096));
      const w = s.writable.getWriter();
      const back = readAll(s.readable);
      await w.write(data); await w.close();
      const got = await back;
      if (got.length === data.length && got.every((b, i) => b === data[i])) st.c2s++; else st.c2sBad++;
    }
  };
  // server-opened streams: read all, echo back, close
  const serverLoop = async () => {
    const r = wt.incomingBidirectionalStreams.getReader();
    for (;;) {
      const { value: s, done } = await r.read(); if (done) return;
      (async () => {
        const got = await readAll(s.readable);
        const w = s.writable.getWriter(); await w.write(got); await w.close(); st.s2c++;
      })().catch(e => st.errors.length < 5 && st.errors.push('s2c ' + e));
    }
  };
  const tick = setInterval(() => console.log(JSON.stringify({ t: Math.round((end - Date.now()) / 1000), ...st, errors: st.errors.length })), 60000);
  serverLoop().catch(e => st.errors.push('accept ' + e));
  await Promise.all([1, 2, 3, 4].map(() => clientLoop().catch(e => st.errors.length < 5 && st.errors.push('c2s ' + e))));
  clearInterval(tick);
  wt.close();
  return st;
}, [url, hash, Number(secs)]);
console.log('RESULT ' + JSON.stringify(res));
await browser.close();
srv.close();
