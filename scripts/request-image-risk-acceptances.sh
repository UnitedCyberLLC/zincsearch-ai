#!/usr/bin/env bash
# Ask for time-limited risk acceptances for the open, fixable Trivy findings of three images whose fixes need an upstream rebuild.
# Each finding becomes one request through the console's audited API; someone then approves or rejects it in the console.
#
#   KUBESEARCH_TOKEN=<token> scripts/request-image-risk-acceptances.sh                      # dry run: counts per image, sends nothing
#   KUBESEARCH_TOKEN=<token> scripts/request-image-risk-acceptances.sh --apply               # sends the requests
#   KUBESEARCH_TOKEN=<token> scripts/request-image-risk-acceptances.sh --apply --skip hostpath
#
# Images (a target matches when it contains the text):  hostpath  gpu-operator  registry
# The registry request targets the derived image kubesearch-registry. Run it after that image has been scanned;
# until then the old registry digest is the only one with findings, and it is retired as stale.
# The reasons below record what was checked on 2026-11-30 against the image binaries. They are claims a reviewer will rely on:
# re-read them before --apply, and change them if the facts have changed. Nothing is guessed here.
set -euo pipefail

SERVER="${KUBESEARCH_SERVER:-http://127.0.0.1:4083}"
API="${SERVER%/}"; [[ "$API" != */api ]] && API="$API/api"
APPLY=0; SKIP=""
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --skip) shift; SKIP="${SKIP} ${1:-}" ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "${KUBESEARCH_TOKEN:-}" ] || { echo "set KUBESEARCH_TOKEN (a token that can request risk acceptances)" >&2; exit 1; }
AUTH=(-H "Authorization: Bearer $KUBESEARCH_TOKEN" -H "X-Requested-With: KubeSearch")

declare -A MATCH DAYS REASON
MATCH[hostpath]="cdkbot/hostpath-provisioner"
DAYS[hostpath]=30
REASON[hostpath]="Go modules and stdlib compiled into the cdkbot/hostpath-provisioner binary. A fixed version exists for each, but the publisher has shipped no image since 1.6.0 (2025-09-08), and rebuilding is an unsupported fork. The two criticals are not in CISA KEV as of 2026-11-17. CVE-2026-33186: the binary links grpc codes, status, grpclog and connectivity only, with no gRPC server and no authz package, so the vulnerable path does not exist (checked 2026-11-30 against the 1.6.0 image: Go build info and function table). CVE-2025-68121: needs a TLS config whose CAs change between handshakes; the program is a client-go Kubernetes client and no such use was found, but this was not proven. The pod runs as root with host-path access and is cluster-internal. Review by expiry; replace the add-on if no new tag ships."

MATCH[gpu-operator]="kubesearch-gpu-operator"
DAYS[gpu-operator]=30
REASON[gpu-operator]="Go modules and stdlib compiled into the AMD GPU Operator manager (Go 1.26.5) and the kubectl it bundles (Go 1.26.4). v1.5.1 (2026-07-21) is the newest release, and the OS layer is already upgraded in our derived image. Not reachable (checked 2026-11-30 against the image binaries): the Argo Workflows finding, because the binary links Argo's API types only, with no controller or server, and the cluster has no Argo; the gRPC findings, because no gRPC server or authz package is linked; x/net/html, which is not linked. Remaining: HTTP/2 denial-of-service, idna, dnsmessage, x/text and stdlib items in linked packages, on ClusterIP-only services, running as a non-root user (201). Re-check for a release built on Go 1.26.9 or later."

MATCH[registry]="kubesearch-registry"
DAYS[registry]=14
REASON[registry]="Go modules and stdlib compiled into the upstream registry 3.1.2 binary (Go 1.26.8), the latest tag (2026-11-11); OS packages are upgraded in our derived image. The binary includes a gRPC server, go-jose and HTTP handling, so these findings are in reachable code. Compensating controls: ClusterIP service on port 5000 in flux-system with a NetworkPolicy that allows ingress only from source-controller; no outside reachability; artifacts are cosign-signed and verified on publish. Not verified: whether the registry enforces authentication. Review in 14 days; upgrade when a registry release builds on a fixed Go."

total=0
for key in hostpath gpu-operator registry; do
  case " $SKIP " in *" $key "*) echo "skip   $key"; continue ;; esac
  found=0; sent=0; failed=0; off=0
  while :; do
    page="$(curl -sS --fail "${AUTH[@]}" -G "$API/v1/findings" \
      --data-urlencode "status=open" --data-urlencode "kind=vulnerability" --data-urlencode "scanner=trivy" \
      --data-urlencode "fixable=true" --data-urlencode "target=${MATCH[$key]}" \
      --data-urlencode "limit=500" --data-urlencode "offset=$off")"
    rows="$(python3 -c '
import json, sys
for f in json.load(sys.stdin)["items"]:
    print(f["fingerprint"])' <<<"$page")"
    n="$(grep -c . <<<"$rows" || true)"
    [ "$n" -gt 0 ] || break
    found=$((found + n))
    if [ "$APPLY" = 1 ]; then
      while IFS= read -r fp; do
        [ -n "$fp" ] || continue
        body="$(python3 -c '
import json, sys
fp, reason, days = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"fingerprint": fp, "reason": reason, "days": days, "fix_unusable_reason": reason}))' "$fp" "${REASON[$key]}" "${DAYS[$key]}")"
        code="$(curl -sS -o /tmp/ks-risk.out -w '%{http_code}' -X POST "$API/v1/risk-acceptances" \
          "${AUTH[@]}" -H 'Content-Type: application/json' -d "$body")"
        if [ "$code" = 201 ]; then sent=$((sent + 1)); else failed=$((failed + 1)); echo "  $code  ${fp:0:12}  $(head -c 140 /tmp/ks-risk.out)"; fi
        rm -f /tmp/ks-risk.out
      done <<<"$rows"
    fi
    [ "$n" -lt 500 ] && break
    off=$((off + 500))
  done
  total=$((total + found))
  if [ "$APPLY" = 1 ]; then echo "$key: $found open fixable findings, $sent requested, $failed refused (${DAYS[$key]} days)"
  else echo "$key: $found open fixable findings would be requested for ${DAYS[$key]} days"; fi
done
[ "$APPLY" = 1 ] || echo "$total requests in all; run again with --apply, or --skip <name> to leave one image out"
