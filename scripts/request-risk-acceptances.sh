#!/usr/bin/env bash
# Submit bulk risk-acceptance requests for open Trivy findings that have no fix.
# usage: scripts/request-risk-acceptances.sh REQUESTS.json [--apply]
# Without --apply it only prints what it would send. With --apply it asks for your console login and posts each call.
# Each call creates one pending request per (cluster, package) group; a DIFFERENT person must approve each within 24 hours
# (approval_ttl_hours), or it expires. You cannot approve your own request. Findings that have a fix are never included.
# Needs the console API reachable at KUBESEARCH_URL (default http://localhost:4083, from: kubectl -n zincsearch port-forward svc/z 4083:4080).
set -euo pipefail
file="${1:?usage: $0 REQUESTS.json [--apply]}"; apply=0; [ "${2:-}" = "--apply" ] && apply=1
base="${KUBESEARCH_URL:-http://localhost:4083}"
case "$base" in
  https://*|http://localhost|http://localhost:*|http://127.0.0.1|http://127.0.0.1:*) ;;
  *) echo "refusing to send credentials over plain HTTP to $base (use https, or localhost through a port-forward)" >&2; exit 1 ;;
esac
python3 -I - "$file" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
print(d["policy"])
for c in d["calls"]:
    b=c["body"]; print(f'  {c["name"]}: {len(b["components"])} packages, {b["days"]} days, reason {len(b["reason"])} characters')
PY
[ "$apply" = 1 ] || { echo "dry run: nothing sent. Add --apply to submit."; exit 0; }
read -rp "Console user id: " user; read -rsp "Password: " pass; echo
n=$(python3 -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["calls"]))' "$file")
for i in $(seq 0 $((n-1))); do
  body=$(python3 -I -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["calls"][int(sys.argv[2])]["body"]))' "$file" "$i")
  # The credential goes to curl on stdin (-K -), not in its arguments, so it is not visible in the process list.
  out=$(printf 'user = "%s:%s"\n' "$user" "$pass" | curl -s -m 60 -K - -w '\n%{http_code}' -H 'Content-Type: application/json' \
        -H 'X-Requested-With: KubeSearch' -X POST "$base/api/v1/risk-acceptances/bulk" -d "$body")
  code=${out##*$'\n'}; echo "call $((i+1))/$n -> HTTP $code: $(printf '%s' "${out%$'\n'*}" | python3 -I -c 'import json,sys
try:
    d=json.load(sys.stdin); print({k:(v if not isinstance(v,list) else len(v)) for k,v in d.items()})
except Exception: print("(not JSON)")' | cut -c1-200)"
done
unset pass
