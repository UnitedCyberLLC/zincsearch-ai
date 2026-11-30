#!/usr/bin/env bash
# Retire the Trivy findings of images that no longer run in the cluster, using the console's audited Retire action.
#
#   KUBESEARCH_TOKEN=<token with approve scope> scripts/retire-stale-images.sh            # dry run: lists what would be retired
#   KUBESEARCH_TOKEN=<token with approve scope> scripts/retire-stale-images.sh --apply    # retires them
#
# An image is kept when its reference, or its digest, matches a container image running in any pod, or when the target is the same
# repository and tag as a running image that is pinned by digest (the report was sent under the tag name). Targets that are not
# images (source:, cis:, k8s:) are always kept. Everything else that
# the inventory lists is retired with a reason and an audit record. Read the dry run before using --apply.
set -euo pipefail

SERVER="${KUBESEARCH_SERVER:-http://127.0.0.1:4083}"
API="${SERVER%/}"; [[ "$API" != */api ]] && API="$API/api"
APPLY=0; [ "${1:-}" = "--apply" ] && APPLY=1
REASON="${KUBESEARCH_RETIRE_REASON:-Replaced by an upgraded image; no longer running in the cluster ($(date +%F))}"
# KUBESEARCH_TARGETS_FILE (one target per line) replaces the inventory call so a dry run needs no token. --apply always needs the token.
TARGETS_FILE="${KUBESEARCH_TARGETS_FILE:-}"
# Sign in with KUBESEARCH_TOKEN (approve scope), or, when it is not set, with your console user name and password over HTTP Basic (asked, not echoed or stored).
AUTH=()
if [ -z "$TARGETS_FILE" ] || [ "$APPLY" = 1 ]; then
  if [ -n "${KUBESEARCH_TOKEN:-}" ]; then AUTH=(-H "Authorization: Bearer $KUBESEARCH_TOKEN")
  else
    [ -t 0 ] || { echo "set KUBESEARCH_TOKEN, or run in a terminal to sign in with your console login" >&2; exit 1; }
    read -r -p "console user: " KS_USER; read -r -s -p "console password: " KS_PASS; echo
    CURLRC="$(mktemp)"; chmod 600 "$CURLRC"; trap 'rm -f "$CURLRC"' EXIT  # keeps the password out of the process list
    printf 'user = "%s:%s"\n' "$KS_USER" "$KS_PASS" > "$CURLRC"; unset KS_PASS
    AUTH=(-K "$CURLRC")
  fi
fi

running="$(kubectl get pods -A -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{range .spec.initContainers[*]}{.image}{"\n"}{end}{end}' | sort -u)"
[ -n "$running" ] || { echo "no running images found: is kubectl pointed at the right cluster?" >&2; exit 1; }

if [ -n "$TARGETS_FILE" ]; then targets="$(cat "$TARGETS_FILE")"; else
targets="$(curl -sS --fail "${AUTH[@]}" "$API/v1/inventory" \
  | python3 -c 'import sys,json; [print(i["target"]) for i in json.load(sys.stdin)["items"]]')"; fi
# running images without their digest, to compare with targets named by repository and tag
running_nodigest="$(sed -e 's/@sha256:[0-9a-f]*$//' -e 's#^docker.io/##' -e 's#^library/##' <<<"$running" | sort -u)"

n=0
while IFS= read -r t; do
  [ -n "$t" ] || continue
  digest="${t##*@}"; [ "$digest" = "$t" ] && digest=""
  norm="${t#docker.io/}"; norm="${norm#library/}"
  if grep -qxF -e "$t" -e "docker.io/$t" -e "docker.io/library/$t" <<<"$running" \
     || { [ -n "$digest" ] && grep -qF -e "$digest" <<<"$running"; } \
     || grep -qxF -e "$norm" <<<"$running" \
     || { [ -z "$digest" ] && grep -qxF -e "$norm" <<<"$running_nodigest"; } \
     || [[ "$t" == "source:"* || "$t" == "cis:"* || "$t" == "k8s:"* ]]; then
    echo "keep    $t"; continue
  fi
  if [ "$APPLY" = 1 ]; then
    body="$(python3 -c 'import json,sys; print(json.dumps({"target":sys.argv[1],"reason":sys.argv[2]}))' "$t" "$REASON")"
    code="$(curl -sS -o /tmp/ks-retire.out -w '%{http_code}' -X POST "$API/v1/inventory/retire" \
      "${AUTH[@]}" -H 'Content-Type: application/json' -d "$body")"
    echo "$code  retire  $t  $(head -c 120 /tmp/ks-retire.out)"; rm -f /tmp/ks-retire.out
  else
    echo "would retire  $t"
  fi
  n=$((n+1))
done <<<"$targets"
[ "$APPLY" = 1 ] && echo "retired $n image(s)" || echo "$n image(s) would be retired; run again with --apply"
