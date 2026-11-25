#!/usr/bin/env bash
# Approve the pending no-fix risk-acceptance requests in one pass, as the console user you sign in with.
# usage: scripts/approve-risk-acceptances.sh [--apply] [--skip-critical] [--kind risk_acceptance|tool_upgrade]
# Without --apply it lists what is pending and sends nothing. With --apply it asks for your console login and an approval
# reason, shows the count, and needs you to type the count back before it approves anything.
# Approving your own requests works only while KUBESEARCH_ALLOW_SELF_APPROVAL=true (ADR-050); each decision then needs a reason
# of at least 20 characters and is audited as self_approved. --skip-critical leaves groups with a critical finding pending,
# for a second approver.
# Needs the console API at KUBESEARCH_URL (default http://localhost:4083, from: kubectl -n zincsearch port-forward svc/z 4083:4080).
set -euo pipefail
apply=0; skipcrit=0; kind=risk_acceptance
while [ $# -gt 0 ]; do case "$1" in --apply) apply=1 ;; --skip-critical) skipcrit=1 ;; --kind) shift; kind="${1:-}" ;; *) echo "unknown option: $1" >&2; exit 2 ;; esac; shift; done
case "$kind" in risk_acceptance|tool_upgrade) ;; *) echo "--kind must be risk_acceptance or tool_upgrade" >&2; exit 2 ;; esac
base="${KUBESEARCH_URL:-http://localhost:4083}"
case "$base" in
  https://*|http://localhost|http://localhost:*|http://127.0.0.1|http://127.0.0.1:*) ;;
  *) echo "refusing to send credentials over plain HTTP to $base (use https, or localhost through a port-forward)" >&2; exit 1 ;;
esac

read -rp "Console user id: " user; read -rsp "Password: " pass; echo
# The credential goes to curl on stdin (-K -), not in its arguments.
call() { printf 'user = "%s:%s"\n' "$user" "$pass" | curl -s -m 60 -K - -w '\n%{http_code}' -H 'Content-Type: application/json' \
         -H 'X-Requested-With: KubeSearch' "$@"; }

out=$(call "$base/api/v1/governance?kind=$kind&status=pending&limit=500")
code=${out##*$'\n'}; body=${out%$'\n'*}
[ "$code" = 200 ] || { echo "listing failed: HTTP $code" >&2; unset pass; exit 1; }
ids=$(printf '%s' "$body" | SKIPCRIT=$skipcrit python3 -I -c '
import json,os,sys
items=json.load(sys.stdin)["items"]; skip=os.environ["SKIPCRIT"]=="1"; keep=[]; held=0
for r in items:
    crit=((r.get("payload") or {}).get("group") or {}).get("by_severity",{}).get("critical",0)
    if skip and crit: held+=1; continue
    keep.append(r["id"])
print(" ".join(map(str,keep)))
print(f"{len(items)} pending, {len(keep)} to approve, {held} held back (critical)", file=sys.stderr)')
set -- $ids; n=$#
[ "$n" -gt 0 ] || { echo "nothing to approve"; unset pass; exit 0; }
[ "$apply" = 1 ] || { echo "dry run: nothing sent. Add --apply to approve $n requests."; unset pass; exit 0; }

read -rp "Approval reason (20+ characters, kept in the audit log): " reason
[ "${#reason}" -ge 20 ] || { echo "reason is too short" >&2; unset pass; exit 1; }
read -rp "Type $n to approve $n requests: " typed
[ "$typed" = "$n" ] || { echo "not confirmed; nothing approved"; unset pass; exit 1; }

payload=$(python3 -I -c 'import json,sys; print(json.dumps({"reason": sys.argv[1]}))' "$reason")
ok=0; bad=0
for id in "$@"; do
  out=$(call -X POST "$base/api/v1/governance/$id/approve" -d "$payload"); code=${out##*$'\n'}
  if [ "$code" = 200 ]; then ok=$((ok+1)); else bad=$((bad+1)); echo "request $id -> HTTP $code: $(printf '%s' "${out%$'\n'*}" | cut -c1-160)"; fi
done
unset pass
echo "approved $ok, failed $bad"
