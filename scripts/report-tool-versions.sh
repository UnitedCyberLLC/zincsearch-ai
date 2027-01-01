#!/usr/bin/env bash
# Report the versions of the tools installed on THIS host to the console (Integrations page).
# The cluster cannot run Trivy, Grype or cosign itself, so it only learns their versions when something reports them.
#
#   scripts/report-tool-versions.sh [--dry-run]   # uses the saved ingest token; or KUBESEARCH_TOKEN=<token with ingest scope>
#
# Reads only `<tool> version` output. A tool that is not installed is skipped, never guessed.
set -euo pipefail

SERVER="${KUBESEARCH_SERVER:-http://127.0.0.1:4083}"
API_URL="${SERVER%/}"
[[ "$API_URL" != */api ]] && API_URL="$API_URL/api"
PATH="$PATH:$HOME/go/bin"
DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1
AUTH=()
TOKEN_FILE="${KUBESEARCH_TOKEN_FILE:-$HOME/.config/unitedcyber/kubesearch-ingest.token}"  # saved by scan-cluster-images.sh --setup-token
if [ -z "${KUBESEARCH_TOKEN:-}" ] && [ -s "$TOKEN_FILE" ]; then KUBESEARCH_TOKEN="$(cat "$TOKEN_FILE")"; fi
if [ "$DRY" != 1 ]; then
  if [ -n "${KUBESEARCH_TOKEN:-}" ]; then
    AUTH=(-H "Authorization: Bearer $KUBESEARCH_TOKEN")
  else
    [ -t 0 ] || { echo "set KUBESEARCH_TOKEN (ingest scope), run in a terminal to sign in, or use --dry-run" >&2; exit 1; }
    read -r -p "console user: " KS_USER
    read -r -s -p "console password: " KS_PASS; echo
    CURLRC="$(mktemp)"; chmod 600 "$CURLRC"; trap 'rm -f "$CURLRC"' EXIT
    printf 'user = "%s:%s"\n' "$KS_USER" "$KS_PASS" > "$CURLRC"; unset KS_PASS
    AUTH=(-K "$CURLRC" -H "X-Requested-With: KubeSearch")
  fi
fi

first_version() { grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1; }

declare -A CMD=(
  [trivy]="trivy --version"
  [grype]="grype version"
  [cosign]="cosign version"
  [cyclonedx]="cyclonedx --version"
  [owasp-cve-lite]="cve-lite --version"
)
ok=0
for tool in "${!CMD[@]}"; do
  bin="${CMD[$tool]%% *}"
  command -v "$bin" >/dev/null || { echo "skip   $tool (not installed)"; continue; }
  # cosign prints a banner whose first number can be unrelated, so read its GitVersion line.
  if [ "$tool" = cosign ]; then v=$(${CMD[$tool]} 2>&1 | grep -i 'GitVersion' | first_version || true)
  else v=$(${CMD[$tool]} 2>&1 | first_version || true); fi
  [ -n "$v" ] || { echo "skip   $tool (no version in output)"; continue; }
  if [ "$DRY" = 1 ]; then echo "would report $tool $v"; continue; fi
  code=$(curl -sS -o /dev/null -w '%{http_code}' -X PUT "$API_URL/v1/tools/$tool/version" \
    "${AUTH[@]}" -H 'Content-Type: application/json' -d "{\"version\":\"$v\"}")
  echo "$code  $tool $v"; ok=$((ok+1))
done
[ "$DRY" = 1 ] || echo "reported $ok tool(s)"
