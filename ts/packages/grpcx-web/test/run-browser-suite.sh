#!/bin/sh
# Runs the browser suite on this machine against web_test_server, in the
# official Playwright image (needs cargo and docker; Linux, host network).
# From the repository root: ts/packages/grpcx-web/test/run-browser-suite.sh
# env: PLAYWRIGHT_VERSION (default 1.65.1), BROWSER (default chromium), WS_PORT,
# TCP_PORT, WT_PORT.
set -eu
PLAYWRIGHT_VERSION=${PLAYWRIGHT_VERSION:-1.65.1}
WS_PORT=${WS_PORT:-47811}
TCP_PORT=${TCP_PORT:-47812}
WT_PORT=${WT_PORT:-47813}
work=$(mktemp -d)
cargo build -q -p grpcx --example web_test_server
./target/debug/examples/web_test_server "127.0.0.1:$WS_PORT" "127.0.0.1:$TCP_PORT" \
  "127.0.0.1:$WT_PORT" "$work/cert.sha256" &
server=$!
trap 'kill "$server"; rm -rf "${work:?}"' EXIT
# the server publishes the hash with a rename once it is listening
tries=0
until [ -s "$work/cert.sha256" ]; do
  tries=$((tries + 1))
  [ "$tries" -lt 300 ] || { echo "web_test_server did not start" >&2; exit 1; }
  sleep 0.1
done
docker run --rm --init --network host --ipc=host -v "$PWD":/w -w /w \
  -e BROWSER="${BROWSER:-chromium}" -e WS_PORT="$WS_PORT" -e TCP_PORT="$TCP_PORT" -e PLAYWRIGHT_VERSION="$PLAYWRIGHT_VERSION" \
  -e WT_URL="https://127.0.0.1:$WT_PORT/grpcx" -e WT_CERT_SHA256="$(cat "$work/cert.sha256")" \
  "mcr.microsoft.com/playwright:v$PLAYWRIGHT_VERSION-noble" sh ts/packages/grpcx-web/test/run-in-container.sh
