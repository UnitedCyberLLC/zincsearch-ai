"""Facts for the Ask assistant: what the console's Findings, Overview and Radar pages say, as short citable lines.

Ask used to look only at alerts, the last hour of logs and runbooks, so "how many critical vulnerabilities do we have" found
nothing and got the "no matching data" answer. These lines come from the same queries as the console, with no model involved,
and each has a key (`fact/security`, `finding/<id>`) the answer may cite like a log key.
"""

from __future__ import annotations

import re
from typing import Any

from .. import briefing, repo

_TOPIC = re.compile(
    r"vulnerab|\bcves?\b|critical|\bhigh\b|\bfix|patch|finding|misconfig|drift|radar|inventor|\bimages?\b|\bscan|\bcks\b|security|"
    r"accepted|deferred|summary|overview|health|posture|trivy|cosign|sbom|problem", re.I)
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def wants_facts(question: str) -> bool:
    return bool(_TOPIC.search(question))


def _line(f: dict[str, Any]) -> str:
    fix = f"fixed in {f['fixed_version']}" if f.get("fixed_version") else "no fix yet"
    return (f"{f['severity']} {f.get('vuln_id') or f.get('title') or ''} in {f.get('component') or '-'} {f.get('version') or ''} "
            f"on {f.get('target') or '-'}; {fix}; status {f['status']}").replace("  ", " ")


def gather_facts(conn: Any, question: str, terms: list[str]) -> list[dict[str, str]]:
    """Summary lines when the question is about security or cluster health, and the findings it names."""
    out: list[dict[str, str]] = []
    if wants_facts(question):
        facts = briefing.load_facts(conn)
        sec = " ".join(briefing.security_sentences(facts["risk"]))
        v = facts["vuln"]
        if v.get("cves"):  # for questions that ask about the scanner's labels; they do not set the deadlines above
            sec += f" For reference, the scanner's severity labels: {int(v.get('critical') or 0)} critical and {int(v['cves']) - int(v.get('critical') or 0)} high CVEs are open; these labels do not set the deadlines."
        if sec:
            out.append({"key": "fact/security", "text": sec})
        radar_text = " ".join(briefing.radar_sentences(facts["radar"]))
        if radar_text:
            out.append({"key": "fact/radar", "text": radar_text})
        mis = conn.execute(
            "SELECT kind, severity, count(*) AS n FROM findings WHERE scanner = 'trivy' AND kind IN ('misconfiguration','drift') AND status = 'open' "
            "GROUP BY 1, 2").fetchall()
        if mis:
            out.append({"key": "fact/config", "text": "Open configuration findings: " + ", ".join(f"{r['n']} {r['severity']} {r['kind']}" for r in mis) + "."})
        states = {r["status"]: r["n"] for r in conn.execute(
            "SELECT status, count(*) AS n FROM findings WHERE scanner = 'trivy' AND kind = 'vulnerability' AND status IN ('open','accepted') GROUP BY 1")}
        if states:
            out.append({"key": "fact/status", "text": f"Trivy vulnerabilities: {states.get('open', 0)} open (all severities) and "
                                                        f"{states.get('accepted', 0)} accepted; accepted means no fix exists yet."})
    seen: dict[int, dict[str, Any]] = {}
    for q in [*_CVE.findall(question), *terms[:3]]:
        for f in repo.list_findings(conn, q=q, limit=4)["items"]:
            seen.setdefault(f["id"], f)
    out += [{"key": f"finding/{f['id']}", "text": _line(f)} for f in list(seen.values())[:8]]
    return out
