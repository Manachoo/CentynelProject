#!/usr/bin/env bash
# ── Docker Compose startup validation ─────────────────────────────────
# Validates the IA Forense docker-compose setup without requiring a
# running daemon, and performs live health checks when services are up.
#
# Usage:
#   scripts/check-compose.sh            # static validation (+ live if up)
#   scripts/check-compose.sh --live     # force live checks (starts nothing)
#
# Exit codes:
#   0 — all checks passed
#   1 — static validation failed (compose file malformed/missing services)
#   2 — live checks failed (services up but unhealthy)

set -euo pipefail

COMPOSE_FILE="docker-compose.yml"
FAIL=0
LIVE_ONLY="${1:-}"

echo "── IA Forense compose validation ──"

# ── 1. Static: compose config must parse ─────────────────────────────
if ! docker compose config -q 2>/dev/null; then
  echo "FAIL: docker-compose.yml is invalid or 'docker compose' is unavailable"
  exit 1
fi
echo "PASS: docker-compose.yml parses"

# ── 2. Static: all 6 services defined ──────────────────────────────────
REQUIRED_SERVICES="audit-image db redis api worker frontend"
CONFIG_SERVICES=$(docker compose config --services 2>/dev/null | sort)
for svc in $REQUIRED_SERVICES; do
  if ! echo "$CONFIG_SERVICES" | grep -qx "$svc"; then
    echo "FAIL: missing service '$svc'"
    FAIL=1
  fi
done
[ "$FAIL" -eq 0 ] && echo "PASS: all 6 services present ($REQUIRED_SERVICES)"

# ── 3. Static: health checks configured ──────────────────────────────
HEALTH_SERVICES="db redis api frontend"
for svc in $HEALTH_SERVICES; do
  if ! docker compose config 2>/dev/null | grep -A2 "^  ${svc}:" | grep -q "healthcheck:"; then
    # Fallback: grep the raw compose file (config normalizes structure)
    if ! grep -A40 "^  ${svc}:" "$COMPOSE_FILE" | grep -q "healthcheck:"; then
      echo "FAIL: no healthcheck on '$svc'"
      FAIL=1
    fi
  fi
done
[ "$FAIL" -eq 0 ] && echo "PASS: health checks on db, redis, api, frontend"

# ── 4. Static: worker mounts docker.sock + depends_on audit-image ────
if ! grep -A30 "^  worker:" "$COMPOSE_FILE" | grep -q "/var/run/docker.sock"; then
  echo "FAIL: worker missing docker.sock mount"
  FAIL=1
fi
if ! grep -A30 "^  worker:" "$COMPOSE_FILE" | grep -q "audit-image:"; then
  echo "FAIL: worker missing depends_on audit-image"
  FAIL=1
fi
[ "$FAIL" -eq 0 ] && echo "PASS: worker mounts docker.sock and depends on audit-image"

# ── 5. Static: API quota disabled + frontend API URL set ─────────────
if ! grep -q "IA_QUOTA_ENABLED" "$COMPOSE_FILE"; then
  echo "FAIL: IA_QUOTA_ENABLED not set in compose"
  FAIL=1
fi
if ! grep -q "NEXT_PUBLIC_API_URL" "$COMPOSE_FILE"; then
  echo "FAIL: NEXT_PUBLIC_API_URL not set in compose"
  FAIL=1
fi
[ "$FAIL" -eq 0 ] && echo "PASS: quota flag + frontend API URL configured"

if [ "$FAIL" -ne 0 ]; then
  echo "── Static validation FAILED ──"
  exit 1
fi
echo "── Static validation PASSED ──"

# ── 6. Live checks (only if services appear to be running) ───────────
API_URL="http://localhost:8000/api/v1/health"
FRONTEND_URL="http://localhost:3000"

# Probe once; if the API is not reachable, skip live checks (not a failure
# in static-only runs). --live forces the live phase and fails if down.
probe_api() {
  curl -fsS "$API_URL" >/dev/null 2>&1
}

if [ "$LIVE_ONLY" = "--live" ]; then
  echo "── Live checks (forced) ──"
  LIVE=1
elif probe_api; then
  echo "── API reachable — running live checks ──"
  LIVE=1
else
  echo "── API not reachable — skipping live checks (static-only pass) ──"
  exit 0
fi

LIVE_FAIL=0
if ! curl -fsS "$API_URL" | grep -q '"status":"ok"'; then
  echo "FAIL: API health endpoint did not report ok"
  LIVE_FAIL=1
else
  echo "PASS: API health endpoint responds {\"status\":\"ok\"}"
fi

if ! curl -fsS -o /dev/null "$FRONTEND_URL"; then
  echo "FAIL: frontend did not serve HTTP 200 on :3000"
  LIVE_FAIL=1
else
  echo "PASS: frontend serves on :3000"
fi

if [ "$LIVE_FAIL" -ne 0 ]; then
  echo "── Live checks FAILED ──"
  exit 2
fi
echo "── Live checks PASSED ──"
exit 0
