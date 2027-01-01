#!/usr/bin/env bash
# Send Radar's current cluster issues to the KubeSearch console (replaces the in-cluster k8sgpt run).
#
#   scripts/report-radar.sh               # read Radar, post to the console
#   scripts/report-radar.sh --dry-run     # read Radar and print how many issues it found; send nothing
#
# Radar's network policy admits only the host, so this runs on the host against the Radar port-forward
# (radar-port-forward.service keeps 127.0.0.1:9280 open) rather than from a pod. It only reads Radar's REST API.
# Sign-in is the ingest token that scan-cluster-images.sh --setup-token saves; it never prompts.
set -euo pipefail

RADAR_URL="${RADAR_URL:-http://127.0.0.1:9280}"
SERVER="${KUBESEARCH_SERVER:-http://127.0.0.1:4083}"
API="${SERVER%/}"; [[ "$API" != */api ]] && API="$API/api"
CLUSTER="${KUBESEARCH_CLUSTER:-microk8s}"
TOKEN_FILE="${KUBESEARCH_TOKEN_FILE:-$HOME/.config/unitedcyber/kubesearch-ingest.token}"
DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1

tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
curl -fsS --max-time 30 "${RADAR_URL%/}/api/issues?limit=1000" -o "$tmp" \
  || { echo "cannot read Radar at $RADAR_URL (is radar-port-forward.service running?)" >&2; exit 1; }
count="$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d["issues"]))' "$tmp")" \
  || { echo "Radar did not return an issues list" >&2; exit 1; }
echo "Radar reports $count issue(s)"
matched="$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("total_matched") or 0)' "$tmp")"
[ "$matched" -le "$count" ] || echo "warning: Radar matched $matched issues but returned $count; the console will not close anything from this report" >&2
[ "$DRY" = 1 ] && exit 0

if [ -z "${KUBESEARCH_TOKEN:-}" ] && [ -s "$TOKEN_FILE" ]; then KUBESEARCH_TOKEN="$(cat "$TOKEN_FILE")"; fi
[ -n "${KUBESEARCH_TOKEN:-}" ] || { echo "no ingest token: run scripts/scan-cluster-images.sh --setup-token once, or set KUBESEARCH_TOKEN" >&2; exit 1; }
enc_cluster="$(python3 -I -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$CLUSTER")"
resp="$(curl -sS -w '\n%{http_code}' -X POST "$API/v1/ingest/radar?target=k8s%3Acluster&cluster=${enc_cluster}" \
  -H "Authorization: Bearer $KUBESEARCH_TOKEN" -H 'Content-Type: application/json' --data-binary "@$tmp")"
code="${resp##*$'\n'}"; body="${resp%$'\n'*}"
if [ "$code" = "200" ] || [ "$code" = "201" ]; then echo "$code  $(printf '%s' "$body" | head -c 200)"; else echo "ERR $code  $(printf '%s' "$body" | head -c 200)" >&2; exit 1; fi
