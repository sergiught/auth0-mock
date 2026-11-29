#!/usr/bin/env bash
# Starts a throwaway store mock, applies main.tf with the auth0/auth0 provider, then plans.
# Fails unless the plan is empty. All Terraform state lives in a temp dir.
set -euo pipefail

BIN="${AUTH0_MOCK_BIN:-bin/auth0-mock}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

if [ ! -x "$BIN" ]; then
  echo "ERROR: $BIN is not executable; run make build" >&2
  exit 1
fi
if ! command -v terraform >/dev/null 2>&1; then
  echo "ERROR: terraform is not on PATH" >&2
  exit 1
fi

for port in 9443 9080; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "ERROR: localhost:$port is already in use. Stop the listener and re-run." >&2
    exit 1
  fi
done

WORK_DIR=$(mktemp -d)
MOCK_PID=""
trap '[ -z "$MOCK_PID" ] || { kill "$MOCK_PID" 2>/dev/null || true; wait "$MOCK_PID" 2>/dev/null || true; }; rm -rf "$WORK_DIR"' EXIT

mkdir "$WORK_DIR/tls" "$WORK_DIR/tf"
MGMT_STORE=true HTTPS_ADDR=127.0.0.1:9443 HTTP_ADDR=127.0.0.1:9080 TLS_CACHE_DIR="$WORK_DIR/tls" "$BIN" >"$WORK_DIR/mock.log" 2>&1 &
MOCK_PID=$!

ready=0
for _ in $(seq 1 50); do
  if curl -sf --cacert "$WORK_DIR/tls/tls.crt" https://localhost:9443/healthz >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
if [ "$ready" -ne 1 ]; then
  echo "ERROR: store mock did not become ready within 10s. Log:" >&2
  cat "$WORK_DIR/mock.log" >&2
  exit 1
fi

cp "$ROOT/examples/terraform/main.tf" "$WORK_DIR/tf/"
cd "$WORK_DIR/tf"

# Init before setting SSL_CERT_FILE: it replaces the trust store, so the provider download would fail.
echo "==> terraform init"
env -u SSL_CERT_FILE terraform init -input=false

export SSL_CERT_FILE="$WORK_DIR/tls/tls.crt"
export AUTH0_DOMAIN="localhost:9443"
export AUTH0_CLIENT_ID="mock-client-id"
export AUTH0_CLIENT_SECRET="mock-client-secret"

echo "==> terraform apply"
if ! terraform apply -input=false -auto-approve; then
  echo "ERROR: terraform apply failed. Mock log tail:" >&2
  tail -n 40 "$WORK_DIR/mock.log" >&2
  exit 1
fi

echo "==> terraform plan (must be empty)"
set +e
terraform plan -input=false -detailed-exitcode
code=$?
set -e
if [ "$code" -ne 0 ]; then
  echo "ERROR: terraform plan exited $code (2 means drift after apply)" >&2
  exit 1
fi
echo "OK: apply then plan is clean"
