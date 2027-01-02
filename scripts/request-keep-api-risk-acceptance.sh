#!/usr/bin/env bash
# Ask for a 30-day risk acceptance for the open keep-api findings whose fixes Keep 0.55.0 does not allow (ADR-061).
# One request per package (cluster + component). Someone other than the requester approves each in the console.
#
#   KUBESEARCH_TOKEN=<token> scripts/request-keep-api-risk-acceptance.sh           # dry run: lists what would be covered, sends nothing
#   KUBESEARCH_TOKEN=<token> scripts/request-keep-api-risk-acceptance.sh --apply   # sends the requests
#
# The token is yours (a read or approve token from the console); the ingest token cannot request. It is never printed.
# The reason states what was checked on 2026-12-30: the pins come from the package metadata of Keep 0.55.0, the newest release.
# That upgrading breaks the application is the owner's determination; it was not tested here. Re-read before --apply.
set -euo pipefail

SERVER="${KUBESEARCH_SERVER:-http://127.0.0.1:4083}"
API="${SERVER%/}"; [[ "$API" != */api ]] && API="$API/api"
CLUSTER="${KUBESEARCH_CLUSTER:-microk8s}"
DAYS=30
COMPONENTS=(starlette python-multipart urllib3 cryptography pyOpenSSL)
APPLY=0; [ "${1:-}" = "--apply" ] && APPLY=1
[ -n "${KUBESEARCH_TOKEN:-}" ] || { echo "set KUBESEARCH_TOKEN (your console token that can request risk acceptances)" >&2; exit 1; }
AUTH=(-H "Authorization: Bearer $KUBESEARCH_TOKEN" -H "X-Requested-With: KubeSearch")

REASON="Keep 0.55.0 (newest release, 2026-11-03) pins these packages in its own metadata: fastapi >=0.115.6,<0.116 keeps starlette below 0.42; python-multipart <0.0.19; urllib3 <2.7.0; auth0-python keeps cryptography below 44 and pyOpenSSL 24.3 needs cryptography below 45. Fixed versions exist for every finding. Checked 2027-01-01 for starlette CVE-2026-48710 (in the CISA KEV since 2026-09-02, fixed only in starlette 1.0.1): starlette 1.0.1 needs fastapi 0.133 or newer, and fastapi 0.133 does not load on Keep's pydantic 1.10.19 (ImportError: cannot import name IncEx), so the upgrade cannot be applied to Keep 0.55.0. Keep reads request.url.path for access decisions only in two branches, KEEP_ALLOW_MESH_ALERT_INGESTION=true and KEEP_CLOUDWATCH_DISABLE_API_KEY; neither is set on the running pod. A request with a malformed Host header was refused with 401 Missing API Key, and Traefik returns 404 for it without forwarding it. Reachability of the other packages' vulnerable code was not checked. Review in ${DAYS} days or when a Keep release newer than 0.55.0 is published."
FIXREASON="The owner has determined that upgrading these packages would break Keep's functionality, because Keep 0.55.0 pins them to older versions. The upgrade was not tested here. The newest Keep release (0.55.0) has no dependency updates."

echo "Findings that would be covered (open Trivy findings in the packages below, cluster $CLUSTER):"
curl -fsS "${AUTH[@]}" "$API/v1/findings?scanner=trivy&kind=vulnerability&status=open&limit=500&cluster=$CLUSTER&target=kubesearch-keep-api" \
 | python3 -c '
import json,sys,collections
want=set(sys.argv[1:]); c=collections.Counter(); tg=set()
for f in json.load(sys.stdin)["items"]:
    if f["component"] in want and f["fixed_version"]:
        c[f["component"]]+=1; tg.add(f["target"])
for k,v in sorted(c.items()): print(f"  {k}: {v}")
print("  images:", ", ".join(sorted(tg)) or "none"); print("  total:", sum(c.values()))' "${COMPONENTS[@]}"
echo "Note: the request covers every open finding in these packages on $CLUSTER, in any image; check the image list above is only keep-api."
[ "$APPLY" = 1 ] || { echo "Dry run. Add --apply to send."; exit 0; }

BODY="$(python3 - "$REASON" "$FIXREASON" "$DAYS" "$CLUSTER" "${COMPONENTS[@]}" <<'PY'
import json,sys
reason,fix,days,cluster,*comps=sys.argv[1:]
print(json.dumps({"reason":reason,"days":int(days),"cluster":cluster,"components":comps,"fix_unusable_reason":fix}))
PY
)"
curl -fsS "${AUTH[@]}" -H 'Content-Type: application/json' -d "$BODY" "$API/v1/risk-acceptances/bulk"; echo
echo "Now approve each request in the console (Risk acceptances) as a different user."
