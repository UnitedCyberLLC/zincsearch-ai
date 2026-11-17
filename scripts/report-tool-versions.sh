#!/usr/bin/env bash
# Report the versions of the tools installed on THIS host to the console (Integrations page).
# The cluster cannot run Trivy, Grype or cosign itself, so it only learns their versions when something reports them.
#
#   KUBESEARCH_TOKEN=<token with ingest scope> scripts/report-tool-versions.sh [--dry-run]
#
# Reads only `<tool> version` output. A tool that is not installed is skipped, never guessed.
set -euo pipefail

SERVER="${KUBESEARCH_SERVER:-http://127.0.0.1:4083}"
API_URL="${SERVER%/}"
[[ "$API_URL" != */api ]] && API_URL="$API_URL/api"
PATH="$PATH:$HOME/go/bin"
DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1
[ "$DRY" = 1 ] || [ -n "${KUBESEARCH_TOKEN:-}" ] || { echo "set KUBESEARCH_TOKEN (ingest scope), or use --dry-run" >&2; exit 1; }

first_version() { grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1; }

declare -A CMD=(
  [trivy]="trivy --version"
  [grype]="grype version"
  [cosign]="cosign version"
  [cyclonedx]="cyclonedx --version"
  [k8sgpt]="k8sgpt version"
  [owasp-cve-lite]="cve-lite --version"
  [flux]="flux --version"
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
    -H "Authorization: Bearer $KUBESEARCH_TOKEN" -H 'Content-Type: application/json' -d "{\"version\":\"$v\"}")
  echo "$code  $tool $v"; ok=$((ok+1))
done
[ "$DRY" = 1 ] || echo "reported $ok tool(s)"
