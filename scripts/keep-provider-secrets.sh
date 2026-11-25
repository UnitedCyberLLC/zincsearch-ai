#!/usr/bin/env bash
# Create the Secret keep/keep-provider-secrets that holds the Keep provider files which contain credentials.
# usage: scripts/keep-provider-secrets.sh
# Prompts for a Grafana service-account token (Viewer role is enough) and a Mattermost incoming-webhook URL.
# Nothing is echoed or written outside a mode-700 temp directory that is removed on exit. Re-run it to rotate either value.
set -euo pipefail
GRAFANA_HOST="${KEEP_GRAFANA_HOST:-http://192.168.10.50:3000}"
GRAFANA_PROM_UID="${KEEP_GRAFANA_PROM_UID:-PBFA97CFB590B2093}"
umask 077
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT

read -rsp "Grafana service-account token: " gt; echo
read -rsp "Mattermost incoming webhook URL (a new one for Keep): " mu; echo
[ -n "$gt" ] && [ -n "$mu" ] || { echo "both values are required" >&2; exit 1; }

printf 'name: grafana-lab\ntype: grafana\nauthentication:\n  host: "%s"\n  token: "%s"\n  datasource_uid: "%s"\n' \
  "$GRAFANA_HOST" "$gt" "$GRAFANA_PROM_UID" > "$d/grafana.yaml"
printf 'name: mattermost-alerts\ntype: mattermost\nauthentication:\n  webhook_url: "%s"\n' "$mu" > "$d/mattermost.yaml"
unset gt mu

kubectl -n keep create secret generic keep-provider-secrets \
  --from-file=grafana.yaml="$d/grafana.yaml" --from-file=mattermost.yaml="$d/mattermost.yaml" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
echo "Secret keep/keep-provider-secrets written. Tell Claude, or run: kubectl -n keep rollout restart deploy/keep-backend"
