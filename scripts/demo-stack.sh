#!/usr/bin/env bash
# Run the whole stack locally with synthetic demo data: PostgreSQL 18 + pgvector (Docker), the Go server
# with the console, the core service, and the `kubesearch` CLI.
#
#   scripts/demo-stack.sh up       start (builds what is missing), seed demo data, print the sign-in
#   scripts/demo-stack.sh status
#   scripts/demo-stack.sh down     stop everything and remove the database container
#
# Options: KUBESEARCH_DEMO_SINKS=0 skips the mock Mattermost and Keep receivers; KUBESEARCH_DEMO_DOCS=1 also fetches the
# Kubernetes and MicroK8s documentation for the assistant.
#
# Needs: docker, go, uv, and a built console (cd web && npm ci && npm run build). Ollama with nomic-embed-text and
# a chat model is optional: without it the screens work, but runbook search and the assistant do not.
# Secrets are generated on each `up` and kept in $STATE (mode 0700), never in the repository.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
STATE="${KUBESEARCH_DEMO_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/kubesearch-demo}"
PORT="${KUBESEARCH_DEMO_PORT:-4083}"
CORE_PORT="${KUBESEARCH_DEMO_CORE_PORT:-8093}"
SINK_PORT="${KUBESEARCH_DEMO_SINK_PORT:-8099}"
PG_IMAGE="pgvector/pgvector@sha256:2358fcba361ed2233a5ed81b5fe4ca779ccb304120ce531a3bf51c0ed7e2bc11"
PG_NAME="kubesearch-demo-pg"

need() { command -v "$1" >/dev/null 2>&1 || { echo "demo-stack: $1 is required" >&2; exit 1; }; }

alive() { [ -f "$1" ] && kill -0 "$(cat "$1")" 2>/dev/null; }

stop_pid() {
  if alive "$1"; then kill "$(cat "$1")" 2>/dev/null || true; fi
  rm -f "$1"
}

up() {
  need docker; need go; need uv; need curl; need openssl
  [ -f "$REPO/web/dist/index.html" ] || { echo "demo-stack: build the console first: (cd web && npm ci && npm run build)" >&2; exit 1; }
  if alive "$STATE/server.pid"; then echo "already running; use: $0 down"; exit 1; fi
  mkdir -p "$STATE"; chmod 700 "$STATE"; cd "$STATE"
  rm -rf data

  echo "building the server and CLI..."
  (cd "$REPO" && go build -o "$STATE/kubesearch-server" ./cmd/zincsearch && go build -o "$STATE/kubesearch" ./cmd/kubesearch)

  local pw shared dbpw pgport
  pw="$(openssl rand -hex 12)"; shared="$(openssl rand -hex 24)"; dbpw="$(openssl rand -hex 12)"
  docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
  docker run -d --rm --name "$PG_NAME" -e POSTGRES_PASSWORD="$dbpw" -e POSTGRES_DB=kubesearch -p 127.0.0.1::5432 "$PG_IMAGE" >/dev/null
  pgport="$(docker port "$PG_NAME" 5432/tcp | sed 's/.*://')"
  for _ in $(seq 1 60); do docker exec "$PG_NAME" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
  sleep 2

  umask 077
  cat > env.sh <<ENV
export KUBESEARCH_ADMIN_PASSWORD='$pw'
export KUBESEARCH_DATABASE_URL='postgresql://postgres:$dbpw@127.0.0.1:$pgport/kubesearch'
export KUBESEARCH_CORE_SHARED_SECRET='$shared'
export KUBESEARCH_ZINC_URL='http://127.0.0.1:$PORT'
export KUBESEARCH_CLUSTER_NAME='demo-cluster'
export KUBESEARCH_BIND=127.0.0.1 KUBESEARCH_PORT=$CORE_PORT
ENV
  if [ "${KUBESEARCH_DEMO_SINKS:-1}" = "1" ]; then
    # Stand-ins for Mattermost and Keep so the Integrations page has something to show and test.
    keepkey="$(openssl rand -hex 12)"
    printf "export KUBESEARCH_MATTERMOST_WEBHOOK_URL='http://127.0.0.1:%s/hooks/demo'\nexport KUBESEARCH_KEEP_URL='http://127.0.0.1:%s'\nexport KUBESEARCH_KEEP_API_KEY='%s'\n" "$SINK_PORT" "$SINK_PORT" "$keepkey" >> env.sh
    KEEP_KEY="$keepkey" nohup python3 "$REPO/scripts/mock-sinks.py" "$SINK_PORT" > sinks.log 2>&1 & echo $! > sinks.pid
  fi
  # shellcheck disable=SC1091
  . ./env.sh

  ZINC_FIRST_ADMIN_USER=admin ZINC_FIRST_ADMIN_PASSWORD="$pw" ZINC_DATA_PATH="$STATE/data" ZINC_SERVER_PORT="$PORT" \
    ZINC_SERVER_ADDRESS=127.0.0.1 ZINC_CORE_URL="http://127.0.0.1:$CORE_PORT" ZINC_CORE_SHARED_SECRET="$shared" \
    nohup "$STATE/kubesearch-server" > server.log 2>&1 & echo $! > server.pid
  for _ in $(seq 1 40); do curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null && break; sleep 0.5; done

  mint() { curl -sf -u "admin:$pw" -H 'Content-Type: application/json' -d "{\"name\":\"demo-$1\",\"scope\":\"$1\",\"ttl_hours\":24}" "http://127.0.0.1:$PORT/api/tokens" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])'; }
  local read ingest
  read="$(mint read)"; ingest="$(mint ingest)"
  printf "export KUBESEARCH_ZINC_READ_TOKEN='%s'\nexport KUBESEARCH_ZINC_INGEST_TOKEN='%s'\n" "$read" "$ingest" >> env.sh
  # shellcheck disable=SC1091
  . ./env.sh

  cd "$REPO"
  nohup uv run --package kubesearch-services python -m kubesearch.api.main > "$STATE/core.log" 2>&1 & echo $! > "$STATE/core.pid"
  for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$CORE_PORT/healthz" >/dev/null && break; sleep 0.5; done

  uv run --package kubesearch-services python - <<'PY'
import os
from datetime import datetime, timezone
from pathlib import Path
from kubesearch import db
from kubesearch.api.app import Services
from kubesearch.config import get_settings
from kubesearch.runner import load_runbooks
from kubesearch.seed import SYNTHETIC, log_docs, seed, write_logs

s = get_settings()
with db.pool().connection() as conn:
    db.migrate(conn)
    counts = seed(conn, s)
print("seeded " + ", ".join(f"{v} {k}" for k, v in counts.items()) + f" ({SYNTHETIC})")
n = write_logs(os.environ["KUBESEARCH_ZINC_URL"], os.environ["KUBESEARCH_ZINC_INGEST_TOKEN"], log_docs(datetime.now(timezone.utc)))
print(f"wrote {n} synthetic log lines")
print("runbooks:", load_runbooks(Services(s), Path("docs/runbooks")))
PY
  # A demo log-shipping agent, so the Integrations page lists one. It is registered, not running.
  curl -sf -X POST "http://127.0.0.1:$PORT/api/v1/agents/heartbeat" -H "Authorization: Bearer $KUBESEARCH_ZINC_INGEST_TOKEN" \
    -H 'Content-Type: application/json' -d '{"name":"demo-node-a","node":"demo-node-a","cluster":"demo-cluster","version":"0.1.0","pods":12,"lines_total":48210}' >/dev/null || true
  if [ "${KUBESEARCH_DEMO_DOCS:-0}" = "1" ]; then
    echo "fetching the Kubernetes and MicroK8s documentation (needs the network and Ollama)..."
    uv run --package kubesearch-services kubesearch-docs kubernetes microk8s | grep -E '"(status|url)"' || true
  fi
  cat <<MSG

Console:   http://127.0.0.1:$PORT/ui/
Sign in:   admin / $pw   (kept in $STATE/env.sh)
CLI:       $STATE/kubesearch login --server http://127.0.0.1:$PORT --user admin
Stop:      $0 down
MSG
}

down() {
  stop_pid "$STATE/core.pid"
  stop_pid "$STATE/server.pid"
  stop_pid "$STATE/sinks.pid"
  docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
  echo "stopped. State kept in $STATE (delete it to remove generated secrets and data)."
}

status() {
  for n in server core sinks; do alive "$STATE/$n.pid" && echo "$n: running (pid $(cat "$STATE/$n.pid"))" || echo "$n: stopped"; done
  docker ps --filter "name=$PG_NAME" --format 'postgres: {{.Status}}' | grep . || echo "postgres: stopped"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status) status ;;
  *) echo "usage: $0 up|down|status" >&2; exit 2 ;;
esac
