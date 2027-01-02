#!/usr/bin/env bash
# Fetch the public facts CISA BOD 26-04 needs for each open CVE and send them to the KubeSearch console.
#
#   scripts/report-risk-enrichment.sh                       # look up the CVEs the console is missing, send them
#   scripts/report-risk-enrichment.sh --dry-run             # look up and print; send nothing
#   scripts/report-risk-enrichment.sh --cve CVE-2024-3094   # look up one CVE and print it (no console needed)
#
# Sources (both public, read-only):
#   KEV status   https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
#   Automatable and Technical Impact   CISA Vulnrichment, the CISA-ADP container in the CVE Program's cvelistV5 records
# The cluster may have no route to the internet, so this runs on the host, like report-radar.sh. It signs in with the saved
# ingest token (scripts/scan-cluster-images.sh --setup-token) and never prompts. A lookup that fails on the network is skipped,
# so that CVE stays pending and is retried on the next run; a CVE with no Vulnrichment record is sent with empty values, which
# the console treats with CISA's published fallback.
set -euo pipefail

SERVER="${KUBESEARCH_SERVER:-http://127.0.0.1:4083}"
API="${SERVER%/}"; [[ "$API" != */api ]] && API="$API/api"
TOKEN_FILE="${KUBESEARCH_TOKEN_FILE:-$HOME/.config/unitedcyber/kubesearch-ingest.token}"
MODE=send; ONE=""
case "${1:-}" in --dry-run) MODE=dry ;; --cve) MODE=one; ONE="${2:?give a CVE id}" ;; "") ;; *) echo "unknown option $1" >&2; exit 2 ;; esac

if [ "$MODE" != one ]; then
  if [ -z "${KUBESEARCH_TOKEN:-}" ] && [ -s "$TOKEN_FILE" ]; then KUBESEARCH_TOKEN="$(cat "$TOKEN_FILE")"; fi
  [ -n "${KUBESEARCH_TOKEN:-}" ] || { echo "no ingest token: run scripts/scan-cluster-images.sh --setup-token once, or set KUBESEARCH_TOKEN" >&2; exit 1; }
fi
export API MODE ONE KUBESEARCH_TOKEN="${KUBESEARCH_TOKEN:-}"

exec python3 -I - <<'PY'
import json, os, re, sys, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor

API, MODE, ONE, TOKEN = os.environ["API"], os.environ["MODE"], os.environ["ONE"], os.environ["KUBESEARCH_TOKEN"]
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
UA = {"User-Agent": "kubesearch-risk-enrichment/1.0"}


def get(url: str, headers: dict | None = None, timeout: int = 30) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={**UA, **(headers or {})}), timeout=timeout) as r:
        return r.read()


def call(path: str, body: dict) -> dict:
    req = urllib.request.Request(f"{API}{path}", data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {TOKEN}", "X-Requested-With": "KubeSearch", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def vulnrichment(cve: str) -> tuple[str | None, str | None] | None:
    """(automatable, technical impact) from the CISA-ADP SSVC entry. None when the lookup failed and should be retried."""
    m = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", cve)
    if not m:
        return (None, None)
    url = CVE_URL.format(year=m.group(1), bucket=int(m.group(2)) // 1000, cve=cve)
    try:
        rec = json.loads(get(url))
    except urllib.error.HTTPError as e:
        return (None, None) if e.code == 404 else None
    except (urllib.error.URLError, TimeoutError, ValueError):
        return None
    auto = impact = None
    for adp in rec.get("containers", {}).get("adp", []):
        if adp.get("providerMetadata", {}).get("shortName") != "CISA-ADP":
            continue
        for metric in adp.get("metrics", []):
            ssvc = metric.get("other", {})
            if ssvc.get("type") != "ssvc":
                continue
            for opt in ssvc.get("content", {}).get("options", []):
                auto = opt.get("Automatable", auto)
                impact = opt.get("Technical Impact", impact)
    return (auto if auto in ("yes", "no") else None, impact if impact in ("partial", "total") else None)


kev = {v["cveID"]: v.get("dateAdded") for v in json.loads(get(KEV_URL, timeout=60))["vulnerabilities"]}
print(f"KEV catalog: {len(kev)} entries", file=sys.stderr)
if MODE == "one":
    cves = [ONE]
else:
    pending = call("/v1/risk/pending", {})
    # Past CVEs (resolved, never looked up) only matter for the history chart, and only if they were ever in the KEV.
    past = [c for c in pending.get("history", []) if c in kev]
    cves = pending["cves"] + past
    print(f"{len(past)} past CVE(s) are in the KEV", file=sys.stderr)
print(f"{len(cves)} CVE(s) to look up", file=sys.stderr)

with ThreadPoolExecutor(8) as pool:
    looked = list(pool.map(vulnrichment, cves))
items, retry = [], 0
for cve, v in zip(cves, looked):
    if v is None:
        retry += 1
        continue
    items.append({"vuln_id": cve, "kev": cve in kev, "kev_added": kev.get(cve), "automatable": v[0], "technical_impact": v[1],
                  "source": "CISA KEV + CISA Vulnrichment"})
print(f"looked up {len(items)}; {retry} failed on the network and stay pending; {sum(i['kev'] for i in items)} in the KEV; "
      f"{sum(1 for i in items if i['automatable'] is None)} without Vulnrichment values", file=sys.stderr)
if MODE == "one":
    print(json.dumps(items, indent=2)); sys.exit(0)
if MODE == "dry":
    sys.exit(0)
stored = 0
held = []
for i in range(0, len(items), 500):
    r = call("/v1/risk/enrichment", {"items": items[i:i + 500]})
    stored += r["stored"]
    held += r.get("held", [])
print(f"stored {stored} CVE record(s)", file=sys.stderr)
if held:
    print(f"{len(held)} CVE(s) left in the KEV: this credential may not remove one ({', '.join(held[:5])})", file=sys.stderr)
PY
