#!/usr/bin/env bash
# Work through the open vulnerabilities the console shows: classify them, retire what no longer runs, and say what is left and why.
# usage: scripts/remediate-vulnerabilities.sh [--retire-stale] [--request-accept]
# With no option it only reads (kubectl + the findings database) and prints a plan. It changes nothing.
#   --retire-stale    runs scripts/retire-stale-images.sh --apply (asks for your console login; the audited Retire action)
#   --request-accept  lists open no-fix findings and the command that files their risk-acceptance requests
# What it does NOT do, by policy (ADR-044, ADR-049): raise single Python, Node or Go packages inside Keep or ROCm images, swap gosu,
# or accept a finding that has a fix. Those need an upstream image, so the plan names the image to rebuild or bump after its 7-day cooldown.
# Needs kubectl with access to the zincsearch namespace. It reads no secrets and prints no finding text.
set -euo pipefail
cd "$(dirname "$0")/.."
retire=0; accept=0
for a in "$@"; do case "$a" in --retire-stale) retire=1 ;; --request-accept) accept=1 ;; *) echo "unknown option: $a" >&2; exit 2 ;; esac; done

sql() { kubectl -n zincsearch exec kubesearch-postgres-0 -- psql -U postgres -d kubesearch -At -F'|' -c "$1"; }
OPEN="status='open' and resolved_at is null and kind='vulnerability'"
FIX="coalesce(fixed_version,'')<>''"

running_ids="$(kubectl get pods -A -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.imageID}{"\n"}{end}{range .status.initContainerStatuses[*]}{.imageID}{"\n"}{end}{end}' | sort -u)"
running_refs="$(kubectl get pods -A -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{range .spec.initContainers[*]}{.image}{"\n"}{end}{end}' | sort -u)"
[ -n "$running_refs" ] || { echo "no running images found: is kubectl pointed at the right cluster?" >&2; exit 1; }

echo "== Open vulnerabilities by severity"
sql "select severity, count(*) filter (where $FIX) as fixable, count(*) filter (where not($FIX)) as no_fix, count(*) from findings where $OPEN group by 1 order by array_position(array['critical','high','medium','low','info'], severity)" \
  | awk -F'|' 'BEGIN{printf "%-9s %8s %8s %8s\n","severity","fixable","no_fix","total"} {printf "%-9s %8s %8s %8s\n",$1,$2,$3,$4}'

echo; echo "== Per image: running or stale, fixable by package class (os = image rebuild/bump, lang = policy-blocked)"
sql "select target, count(*) filter (where $FIX and coalesce(data->>'class','')='os-pkgs'), count(*) filter (where $FIX and coalesce(data->>'class','')<>'os-pkgs'), count(*) filter (where not($FIX)) from findings where $OPEN group by 1 order by 2 desc, 3 desc" > /tmp/.remediate.$$
trap 'rm -f /tmp/.remediate.$$' EXIT
python3 -I - "$running_ids" "$running_refs" /tmp/.remediate.$$ <<'PY'
import re, sys
ids, refs, path = sys.argv[1], sys.argv[2], sys.argv[3]
run = set(re.findall(r"sha256:[0-9a-f]{64}", ids + refs))
names = {re.sub(r"^(docker\.io/)?(library/)?", "", r.split("@")[0]) for r in refs.split()}
print(f"{'state':6} {'os':>4} {'lang':>5} {'nofix':>5}  target")
stale = []
for line in open(path):
    t, os_, lang, nofix = line.rstrip("\n").split("|")
    d = re.findall(r"sha256:[0-9a-f]{64}", t)
    nm = re.sub(r"^(docker\.io/)?(library/)?", "", t.split("@")[0])
    if t.startswith(("source:", "cis:", "k8s:")): state = "KEEP"
    elif d: state = "RUN" if d[0] in run else "STALE"
    else: state = "RUN" if nm in names else "STALE"
    if state == "STALE": stale.append(t)
    print(f"{state:6} {os_:>4} {lang:>5} {nofix:>5}  {t[:100]}")
print(f"\n{len(stale)} stale image target(s): retire with --retire-stale (their rows describe images that no longer run).")
PY

echo; echo "== What each remaining group needs"
cat <<'EOF'
  os-pkgs on an upstream image   bump the tag after the 7-day cooldown (scripts/report-tool-versions.sh and the tag survey in DECISIONS.md list them);
                                 pin by digest, scan, update ai-bom/inventory.yaml, write an ADR, run scripts/bom.sh build/check/sign, then flux_publish.sh.
  os-pkgs on a kubesearch-* image rebuild FROM a newer digest-pinned base, push to localhost:32000, re-pin the manifest, same BOM steps.
  lang-pkgs                      blocked by policy unless the whole image is rebuilt upstream; do not raise single packages.
  no-fix                         --request-accept, then scripts/approve-risk-acceptances.sh --apply.
EOF

nofix="$(sql "select count(*) from findings where $OPEN and not($FIX)")"
echo; echo "Open no-fix vulnerabilities not yet accepted: $nofix"
if [ "$accept" = 1 ]; then
  if [ "$nofix" -gt 0 ]; then
    echo "Build REQUESTS.json from these groups, then run: scripts/request-risk-acceptances.sh REQUESTS.json --apply"
    sql "select target, component, count(*) from findings where $OPEN and not($FIX) group by 1,2 order by 3 desc limit 50"
  else echo "Nothing to request."; fi
fi

if [ "$retire" = 1 ]; then
  echo; echo "== Retiring stale image findings"
  scripts/retire-stale-images.sh            # dry run first, so you read the list before anything is sent
  read -rp "Retire these now? Type yes: " ok
  [ "$ok" = yes ] && scripts/retire-stale-images.sh --apply || echo "not retired"
fi
