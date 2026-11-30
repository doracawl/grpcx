#!/bin/sh
# Runs inside the official Playwright image with the repository mounted at
# the working directory and web_test_server listening on the host network.
# env: WS_PORT, TCP_PORT, PLAYWRIGHT_VERSION; optional WT_URL, WT_CERT_SHA256.
set -eu
cd ts/packages/grpcx-web
export PW_TOOLS="${TMPDIR:-/tmp}/grpcx-web-tools"
npm install --silent --no-audit --no-fund --prefix "$PW_TOOLS" \
  "typescript@5.6.3" "playwright@${PLAYWRIGHT_VERSION}"
"$PW_TOOLS/node_modules/.bin/tsc" -p tsconfig.json
node --version
status=0
node --test test/vectors.test.mjs || status=1
node test/node-wt-mapping.mjs || status=1
node test/browser.mjs || status=1
exit "$status"
