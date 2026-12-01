#!/bin/sh
# WebTransport soak against headless Chromium (official Playwright image;
# needs cargo and docker; Linux, host network). The browser keeps four
# streams of its own going and echoes the server's four for SECONDS; the
# server prints its resident memory every 30 s.
# From the repository root: crates/grpcx/tests/browser/wt-soak.sh [SECONDS]
# env: PLAYWRIGHT_VERSION (default 1.65.1), WT_PORT (default 4433).
set -eu
PLAYWRIGHT_VERSION=${PLAYWRIGHT_VERSION:-1.65.1}
WT_PORT=${WT_PORT:-4433}
seconds=${1:-600}
work=$(mktemp -d)
cargo build -q --release -p grpcx --example wt_browser_server
./target/release/examples/wt_browser_server "$WT_PORT" "$work/cert.sha256" &
server=$!
trap 'kill "$server"; rm -rf "${work:?}"' EXIT
tries=0
until [ -s "$work/cert.sha256" ]; do
  tries=$((tries + 1))
  [ "$tries" -lt 300 ] || { echo "wt_browser_server did not start" >&2; exit 1; }
  sleep 0.1
done
docker run --rm --init --network host --ipc=host -v "$PWD":/w -w /w \
  "mcr.microsoft.com/playwright:v$PLAYWRIGHT_VERSION-noble" sh -c "
    npm install --silent --no-audit --no-fund --prefix /tmp/pw playwright-core@$PLAYWRIGHT_VERSION &&
    PW_TOOLS=/tmp/pw node crates/grpcx/tests/browser/wt-soak.mjs \
      https://127.0.0.1:$WT_PORT/echo $(cat "$work/cert.sha256") $seconds"
