#!/usr/bin/env bash
# Starts a throwaway mock from the built binary and runs each quickstart example against it.
set -euo pipefail

BIN="${AUTH0_MOCK_BIN:-bin/auth0-mock}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ ! -x "$BIN" ]; then
  echo "ERROR: $BIN is not executable; run make build" >&2
  exit 1
fi

for port in 8443 8080 9443 9080; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "ERROR: localhost:$port is already in use. Stop the listener and re-run." >&2
    exit 1
  fi
done

MOCK_PID=""
STORE_PID=""
TLS_DIR=""
STORE_TLS_DIR=""
trap '[ -z "$MOCK_PID" ] || kill "$MOCK_PID" 2>/dev/null || true; [ -z "$STORE_PID" ] || kill "$STORE_PID" 2>/dev/null || true; [ -z "$MOCK_PID" ] || wait "$MOCK_PID" 2>/dev/null || true; [ -z "$STORE_PID" ] || wait "$STORE_PID" 2>/dev/null || true; [ -z "$TLS_DIR" ] || rm -rf "$TLS_DIR"; [ -z "$STORE_TLS_DIR" ] || rm -rf "$STORE_TLS_DIR"' EXIT

TLS_DIR=$(mktemp -d)
TLS_CACHE_DIR="$TLS_DIR" "$BIN" >"$TLS_DIR/mock.log" 2>&1 &
MOCK_PID=$!

# A second mock with the Management API store on, for the SDK round-trip test.
STORE_TLS_DIR=$(mktemp -d)
MGMT_STORE=true HTTPS_ADDR=127.0.0.1:9443 HTTP_ADDR=127.0.0.1:9080 TLS_CACHE_DIR="$STORE_TLS_DIR" "$BIN" >"$STORE_TLS_DIR/mock.log" 2>&1 &
STORE_PID=$!

ready=0
for _ in $(seq 1 50); do
  if curl -sf --cacert "$TLS_DIR/tls.crt" https://localhost:8443/healthz >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
if [ "$ready" -ne 1 ]; then
  echo "ERROR: mock did not become ready within 10s. Log:" >&2
  cat "$TLS_DIR/mock.log" >&2
  exit 1
fi

ready=0
for _ in $(seq 1 50); do
  if curl -sf --cacert "$STORE_TLS_DIR/tls.crt" https://localhost:9443/healthz >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
if [ "$ready" -ne 1 ]; then
  echo "ERROR: store mock did not become ready within 10s. Log:" >&2
  cat "$STORE_TLS_DIR/mock.log" >&2
  exit 1
fi

export AUTH0_MOCK_URL="https://localhost:8443/"
export AUTH0_MOCK_CA="$TLS_DIR/tls.crt"
export AUTH0_MOCK_STORE_URL="https://localhost:9443/"

echo "==> curl quickstart"
"$ROOT/examples/http/quickstart.sh"

echo "==> Node quickstart"
(cd examples/node && npm ci --no-audit --no-fund && NODE_EXTRA_CA_CERTS="$AUTH0_MOCK_CA" npm test)

echo "==> Python quickstart"
# Sync before setting SSL_CERT_FILE: it replaces the trust store, uv included, so downloads would fail.
(cd examples/python && env -u SSL_CERT_FILE uv sync --locked -q && SSL_CERT_FILE="$AUTH0_MOCK_CA" uv run --locked -q pytest -q)

echo "==> Go quickstart"
# Download before setting SSL_CERT_FILE: it replaces the trust store, so fetching modules would fail.
# GODEBUG makes Go 1.27+ honour SSL_CERT_FILE on macOS and Windows while go.mod says go 1.26.
# The store mock has its own certificate, so the Go run trusts both.
cat "$AUTH0_MOCK_CA" "$STORE_TLS_DIR/tls.crt" >"$STORE_TLS_DIR/both.crt"
(cd examples/go && env -u SSL_CERT_FILE go mod download && GODEBUG=x509sslcertoverrideplatform=1 SSL_CERT_FILE="$STORE_TLS_DIR/both.crt" go test -count=1 ./...)
