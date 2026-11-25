#!/usr/bin/env bash
# Create the console role "compliance-approver" (core.Read and core.Approve only) and a user on it.
# usage: scripts/create-compliance-approver.sh [--apply] [USER_ID]      (USER_ID defaults to "compliance")
# Without --apply it prints the plan and sends nothing. With --apply it asks for an ADMIN login and for the new user's
# password (twice). Credentials go to curl on stdin or in a mode-600 temp file, never in its arguments.
# The role cannot ingest, write, ask or administer; it can read findings and decide governance requests, but never its own.
set -euo pipefail
apply=0; [ "${1:-}" = "--apply" ] && { apply=1; shift; }
uid="${1:-compliance}"
base="${KUBESEARCH_URL:-http://localhost:4083}"
case "$base" in
  https://*|http://localhost|http://localhost:*|http://127.0.0.1|http://127.0.0.1:*) ;;
  *) echo "refusing to send credentials over plain HTTP to $base (use https, or localhost through a port-forward)" >&2; exit 1 ;;
esac
echo "plan: role compliance-approver = [core.Read, core.Approve]; user $uid on that role; console at $base"
[ "$apply" = 1 ] || { echo "dry run: nothing sent. Add --apply to create them."; exit 0; }

read -rp "Admin user id: " au; read -rsp "Admin password: " ap; echo
read -rsp "New password for $uid (12+ characters): " p1; echo; read -rsp "Repeat it: " p2; echo
[ "$p1" = "$p2" ] && [ "${#p1}" -ge 12 ] || { echo "passwords differ or are shorter than 12 characters" >&2; exit 1; }
umask 077; d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
call() {  # call METHOD PATH BODYFILE
  printf 'user = "%s:%s"\n' "$au" "$ap" | curl -s -m 30 -K - -o "$d/out" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H 'X-Requested-With: KubeSearch' -X "$1" "$base$2" --data @"$3"
}
printf '{"_id":"compliance-approver","name":"Compliance approver","permission":["core.Read","core.Approve"]}' > "$d/role.json"
echo "role -> HTTP $(call POST /api/role "$d/role.json"): $(head -c 160 "$d/out")"
python3 -I -c 'import json,sys; print(json.dumps({"_id":sys.argv[1],"name":"Compliance approver","role":"compliance-approver","password":sys.argv[2]}))' "$uid" "$p1" > "$d/user.json"
echo "user -> HTTP $(call POST /api/user "$d/user.json"): $(head -c 160 "$d/out")"
code=$(printf 'user = "%s:%s"\n' "$uid" "$p1" | curl -s -m 30 -K - -o "$d/out" -w '%{http_code}' "$base/api/session")
echo "sign-in check as $uid -> HTTP $code: $(head -c 200 "$d/out")"
unset ap p1 p2
