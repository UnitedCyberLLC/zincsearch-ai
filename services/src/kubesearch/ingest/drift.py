"""Drift check report: the repository's manifests compared with the live cluster (scripts/drift_check.py).

    {"source": "k8s/", "checked": 31, "drift": [
        {"object": "zincsearch/Deployment/kubesearch-core", "path": "spec.replicas", "declared": "2", "live": "1", "change": "changed"},
        {"object": "zincsearch/Deployment/kubesearch-mcp", "change": "object-missing"}]}

A report is the complete picture of its target, so a drift that was fixed disappears from the next one and is resolved.
One finding is stored per object and field.
"""

from __future__ import annotations

from typing import Any

from ..drift import classify, show
from ..models import FindingIn, ParsedReport
from .common import ReportError, as_dict, as_list, text

DEFAULT_TARGET = "k8s/ (repository manifests)"


def parse(report: Any, target: str | None) -> ParsedReport:
    d = as_dict(report, "drift report")
    if not isinstance(d.get("drift"), list):
        raise ReportError("drift report: expected a 'drift' list")
    tgt = target or text(d.get("source"), 200) or DEFAULT_TARGET
    findings: list[FindingIn] = []
    for item in as_list(d.get("drift")):
        if not isinstance(item, dict) or not text(item.get("object"), 300):
            continue
        obj = text(item.get("object"), 300) or ""
        change = text(item.get("change"), 30) or "changed"
        if change == "object-missing":
            check, sev, path, title = "object-missing", "high", "", "The manifest declares this object but the cluster has none"
            declared = live = None
        else:
            path = text(item.get("path"), 300) or ""
            check, sev = classify(path, change)
            # redacted here as well, so a report built by other tooling cannot store a credential
            declared, live = text(show(path, item.get("declared")), 200), text(show(path, item.get("live")), 200)
            title = f"{path}: declared {declared}, live {live}"
        findings.append(FindingIn(
            scanner="drift", kind="drift", target=tgt, component=obj, vuln_id=f"{check}:{path}" if path else check,
            severity=sev, title=text(title, 300), status="open",
            data={"check": check, "path": path, "declared": declared, "live": live, "change": change},
        ))
    return ParsedReport(scanner="drift", target=tgt, findings=findings, meta={"checked": d.get("checked"), "drifted": len(findings)})
