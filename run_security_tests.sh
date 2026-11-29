#!/usr/bin/env bash
# Spins up a THROW-AWAY instance (fresh data dir + seed), runs the adversarial suite
# against it, then shuts it down. Never point the suite at real data: it tampers with
# the database and storage on purpose.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export SDMS_DATA_DIR="${SDMS_TEST_DATA_DIR:-$ROOT/tests/.testdata}"
export SDMS_PORT="${SDMS_PORT:-5055}"
export SDMS_BASE_URL="http://127.0.0.1:${SDMS_PORT}"
PY="${PYTHON:-python3}"

cd "$ROOT/backend"
"$PY" seed.py --reset
"$PY" run.py > "$ROOT/tests/.server.log" 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do
  curl -sf "$SDMS_BASE_URL/api/health" >/dev/null 2>&1 && break
  sleep 0.5
done
cd "$ROOT"
mkdir -p tests/evidence
"$PY" tests/security_tests.py | tee tests/evidence/console_output.txt
