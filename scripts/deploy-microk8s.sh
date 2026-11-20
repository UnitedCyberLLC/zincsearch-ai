#!/usr/bin/env bash
# Deploy KubeSearch AI to the local MicroK8s cluster: the server, the core service, PostgreSQL 18 + pgvector,
# and Fluent Bit shipping the cluster's container logs. This is the real thing, not the synthetic demo.
#
#   scripts/deploy-microk8s.sh up        build and import the images, create Secrets, apply k8s/, wait for ready
#   scripts/deploy-microk8s.sh forward   open the console on http://127.0.0.1:4083/ui/ (kubectl port-forward)
#   scripts/deploy-microk8s.sh status
#   scripts/deploy-microk8s.sh password  print the admin password from its Secret
#   scripts/deploy-microk8s.sh integrations  turn on alert channels from KUBESEARCH_* variables in your environment
#   scripts/deploy-microk8s.sh down      delete the namespaces zincsearch and logging (asks first; the data goes with them)
#
# Secrets are generated here, kept only in the cluster, and never written to the repository. Re-running `up` keeps
# the Secrets that already exist. Settings: KUBESEARCH_CLUSTER_NAME (default microk8s), KUBESEARCH_OLLAMA_URL
# (default: the node address, port 11434), KUBESEARCH_FORWARD_PORT (default 4083), SKIP_BUILD=1 to reuse local images.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
NS=zincsearch
LOG_NS=logging
CLUSTER="${KUBESEARCH_CLUSTER_NAME:-microk8s}"
PORT="${KUBESEARCH_FORWARD_PORT:-4083}"
STATE="${XDG_CACHE_HOME:-$HOME/.cache}/kubesearch-cluster"
K="kubectl"

need() { command -v "$1" >/dev/null 2>&1 || { echo "deploy-microk8s: $1 is required" >&2; exit 1; }; }
secret_exists() { $K -n "$1" get secret "$2" >/dev/null 2>&1; }
secret_value() { $K -n "$1" get secret "$2" -o "jsonpath={.data.$3}" | base64 -d; }

wait_rollout() { $K -n "$NS" rollout status "$1" --timeout=300s; }

build_images() {
  [ "${SKIP_BUILD:-0}" = "1" ] && return
  need docker
  export OPENUI_TELEMETRY_DISABLED=1
  (cd "$REPO" && docker build -t kubesearch-ai:0.1.0 . && docker build -f Dockerfile.services -t kubesearch-services:0.1.0 .)
}

import_images() {
  for img in kubesearch-ai:0.1.0 kubesearch-services:0.1.0; do
    echo "importing $img into MicroK8s..."
    # The `microk8s` wrapper asks for sudo; the containerd socket is open to the microk8s group, so call ctr directly.
    docker save "$img" | /snap/microk8s/current/bin/ctr --address /var/snap/microk8s/common/run/containerd.sock --namespace k8s.io images import - >/dev/null
  done
}

# Run a command against the server through a short-lived port-forward (the Service is headless).
with_server() {
  local port=14080 pf rc=0
  $K -n "$NS" port-forward pod/zincsearch-0 "$port:4080" >/dev/null 2>&1 & pf=$!
  for _ in $(seq 1 30); do curl -sf "http://127.0.0.1:$port/healthz" >/dev/null && break; sleep 1; done
  "$@" "http://127.0.0.1:$port" || rc=$?
  kill "$pf" 2>/dev/null || true
  return $rc
}

mint_token() { # URL SCOPE NAME
  local pw; pw="$(secret_value "$NS" kubesearch-admin password)"
  curl -sf -u "admin:$pw" -H 'Content-Type: application/json' \
    -d "{\"name\":\"$3\",\"scope\":\"$2\",\"ttl_hours\":8760}" "$1/api/tokens" \
    | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])'
}

make_tokens() {
  local url="$1" read ingest
  read="$(mint_token "$url" read "core-read")"; ingest="$(mint_token "$url" ingest "core-ingest")"
  $K -n "$NS" patch secret kubesearch-core --type merge \
    -p "{\"stringData\":{\"zinc-read-token\":\"$read\",\"zinc-ingest-token\":\"$ingest\"}}" >/dev/null
  # Fluent Bit gets its own ingest-only token, so it can be revoked without touching the core service.
  local fb; fb="$(mint_token "$url" ingest "fluent-bit")"
  $K -n "$LOG_NS" create secret generic kubesearch-ingest --from-literal=token="$fb" >/dev/null
}

up() {
  need kubectl; need curl; need openssl; need python3; need microk8s
  [ "$($K config current-context)" = "microk8s" ] || { echo "deploy-microk8s: kubectl context is not microk8s" >&2; exit 1; }
  build_images; import_images

  $K get namespace "$NS" >/dev/null 2>&1 || $K create namespace "$NS"
  $K get namespace "$LOG_NS" >/dev/null 2>&1 || $K create namespace "$LOG_NS"
  # Network policies match these labels; they are set automatically on current Kubernetes, stated for older ones.
  $K label namespace "$NS" kubernetes.io/metadata.name="$NS" --overwrite >/dev/null
  $K label namespace "$LOG_NS" kubernetes.io/metadata.name="$LOG_NS" --overwrite >/dev/null

  secret_exists "$NS" kubesearch-admin || $K -n "$NS" create secret generic kubesearch-admin \
    --from-literal=user=admin --from-literal=password="$(openssl rand -hex 16)"
  local dbpw
  if secret_exists "$NS" kubesearch-postgres; then dbpw="$(secret_value "$NS" kubesearch-postgres password)"
  else dbpw="$(openssl rand -hex 16)"; $K -n "$NS" create secret generic kubesearch-postgres --from-literal=password="$dbpw"; fi
  secret_exists "$NS" kubesearch-core || $K -n "$NS" create secret generic kubesearch-core \
    --from-literal=database-url="postgresql://postgres:$dbpw@kubesearch-postgres.$NS.svc.cluster.local:5432/kubesearch" \
    --from-literal=shared-secret="$(openssl rand -hex 24)" \
    --from-literal=zinc-read-token=pending --from-literal=zinc-ingest-token=pending

  # The server first: the tokens the other parts need can only be minted by a running server.
  $K apply -f "$REPO/k8s/kube-deployment.yaml"
  $K -n "$NS" rollout status statefulset/zincsearch --timeout=300s

  local tokens_made=0
  if [ "$(secret_value "$NS" kubesearch-core zinc-read-token)" = "pending" ]; then
    with_server make_tokens; tokens_made=1
  fi

  $K apply -f "$REPO/k8s/kubesearch-services.yaml"
  $K -n "$NS" patch configmap kubesearch-config --type merge -p "{\"data\":{\"KUBESEARCH_CLUSTER_NAME\":\"$CLUSTER\",\"KUBESEARCH_OLLAMA_URL\":\"${KUBESEARCH_OLLAMA_URL:-http://$($K get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}'):11434}\"}}" >/dev/null
  [ "$tokens_made" = "1" ] && $K -n "$NS" rollout restart deployment/kubesearch-core deployment/kubesearch-agent deployment/kubesearch-mcp >/dev/null
  $K -n "$NS" rollout status statefulset/kubesearch-postgres --timeout=300s
  for d in kubesearch-core kubesearch-agent kubesearch-mcp; do wait_rollout "deployment/$d"; done

  $K apply -f "$REPO/k8s/ingest-fluent-bit.yaml" -f "$REPO/k8s/fluent-bit-daemonset.yaml"
  $K -n "$LOG_NS" rollout status daemonset/fluent-bit --timeout=300s

  echo
  echo "Deployed to namespaces $NS and $LOG_NS (cluster name: $CLUSTER)."
  echo "Console:   $0 forward   then http://127.0.0.1:$PORT/ui/"
  echo "Sign in:   admin, password from: $0 password"
}

forward() {
  mkdir -p "$STATE"; chmod 700 "$STATE"
  if [ -f "$STATE/forward.pid" ] && kill -0 "$(cat "$STATE/forward.pid")" 2>/dev/null; then echo "already forwarding on port $PORT"; return; fi
  nohup $K -n "$NS" port-forward --address 127.0.0.1 pod/zincsearch-0 "$PORT:4080" < /dev/null > "$STATE/forward.log" 2>&1 &
  echo $! > "$STATE/forward.pid"
  for _ in $(seq 1 30); do curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null && { echo "Console: http://127.0.0.1:$PORT/ui/"; return; }; sleep 1; done
  echo "deploy-microk8s: the forward did not come up; see $STATE/forward.log" >&2; exit 1
}

status() {
  $K -n "$NS" get pods; $K -n "$LOG_NS" get pods
  if [ -f "$STATE/forward.pid" ] && kill -0 "$(cat "$STATE/forward.pid")" 2>/dev/null; then echo "forward: running on port $PORT"; else echo "forward: stopped"; fi
}

# Alert channels. Export the variables for the channels you want, then run this. Only variables that are set are
# stored, in the Secret kubesearch-integrations (never in the repository), and the core service restarts to pick them up.
#   Mattermost  KUBESEARCH_MATTERMOST_WEBHOOK_URL
#   Keep        KUBESEARCH_KEEP_URL (http://keep-backend.keep.svc.cluster.local:8080) and KUBESEARCH_KEEP_API_KEY
#   Slack       KUBESEARCH_SLACK_WEBHOOK_URL
#   Webhook     KUBESEARCH_WEBHOOK_URL and KUBESEARCH_WEBHOOK_SECRET
#   PagerDuty   KUBESEARCH_PAGERDUTY_ROUTING_KEY
#   Email       KUBESEARCH_SMTP_HOST, _PORT, _USER, _PASSWORD, _FROM, _TO, _TLS
integrations() {
  local vars=(MATTERMOST_WEBHOOK_URL KEEP_URL KEEP_API_KEY SLACK_WEBHOOK_URL WEBHOOK_URL WEBHOOK_SECRET PAGERDUTY_ROUTING_KEY
              SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASSWORD SMTP_FROM SMTP_TO SMTP_TLS NOTIFY_MIN_SEVERITY CONSOLE_URL)
  local args=() v name n=0
  for v in "${vars[@]}"; do
    name="KUBESEARCH_$v"
    if [ -n "${!name:-}" ]; then args+=("--from-literal=$name=${!name}"); n=$((n+1)); fi
  done
  [ "$n" -gt 0 ] || { echo "deploy-microk8s: no KUBESEARCH_* channel variables are set; see the comment above this function" >&2; exit 1; }
  $K -n "$NS" delete secret kubesearch-integrations --ignore-not-found >/dev/null
  $K -n "$NS" create secret generic kubesearch-integrations "${args[@]}" >/dev/null
  $K -n "$NS" rollout restart deployment/kubesearch-core >/dev/null
  wait_rollout deployment/kubesearch-core
  echo "$n setting(s) stored. Test each channel from the console (Integrations)"
}

down() {
  read -r -p "Delete namespaces $NS and $LOG_NS and all KubeSearch data in them? [y/N] " a
  [ "$a" = "y" ] || { echo "cancelled"; exit 1; }
  [ -f "$STATE/forward.pid" ] && kill "$(cat "$STATE/forward.pid")" 2>/dev/null || true
  rm -f "$STATE/forward.pid"
  $K delete namespace "$NS" "$LOG_NS"
  $K delete clusterrole kubesearch-describe kubesearch-analyze fluent-bit-read --ignore-not-found
  $K delete clusterrolebinding kubesearch-core-describe kubesearch-agent-analyze fluent-bit-read --ignore-not-found
}

case "${1:-}" in
  up) up ;;
  forward) forward ;;
  status) status ;;
  integrations) integrations ;;
  password) secret_value "$NS" kubesearch-admin password; echo ;;
  down) down ;;
  *) echo "usage: $0 up|forward|status|password|integrations|down" >&2; exit 2 ;;
esac
