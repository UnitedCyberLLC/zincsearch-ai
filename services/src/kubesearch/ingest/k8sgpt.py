"""k8sgpt JSON (`k8sgpt analyze --output json`, run without an AI backend)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from ..models import AlertIn, FindingIn, ParsedReport
from .common import ReportError, as_dict, as_list, text

_HIGH = re.compile(r"back-?off|crashloop|oomkilled|imagepull|errimage|evicted|failed to pull|not ready|unschedulable|0/\d+ nodes", re.I)
_MEDIUM = re.compile(r"error|fail|invalid|missing|not found|no endpoints|unavailable|denied", re.I)


def _severity(kind: str, msg: str) -> str:
    if _HIGH.search(msg):
        return "high"
    if kind.startswith("Security/"):
        return "medium"
    if _MEDIUM.search(msg):
        return "medium"
    return "low"


def parse(report: Any, target: str | None = None) -> ParsedReport:
    d = as_dict(report, "k8sgpt")
    if "results" not in d and "status" not in d:
        raise ReportError("k8sgpt: not a k8sgpt analyze report (no results/status)")
    tgt = target or "k8s:cluster"
    findings: list[FindingIn] = []
    alerts: list[AlertIn] = []
    for r in as_list(d.get("results")):
        if not isinstance(r, dict):
            continue
        kind = text(r.get("kind"), 80) or "Unknown"
        name = text(r.get("name"), 300) or "unknown"
        ns, _, obj = name.partition("/") if "/" in name else ("", "", name)
        messages = [text(e.get("Text"), 600) for e in as_list(r.get("error")) if isinstance(e, dict)]
        messages = [m for m in messages if m] or [text(r.get("details"), 600) or "problem detected"]
        for msg in messages:
            sev = _severity(kind, msg)
            findings.append(
                FindingIn(
                    scanner="k8sgpt", kind="analysis", target=tgt, component=f"{kind}/{name}", severity=sev, title=msg,
                    data={"kind": kind, "name": name, "parent": text(r.get("parentObject"), 200)},
                )
            )
            # Pod/workload problems and anything high become alerts; analyzer chatter stays a finding.
            if sev == "high" and not kind.startswith("Security/"):
                fp = "k8sgpt:" + hashlib.sha256(f"{kind}|{name}|{msg}".encode()).hexdigest()[:32]
                alerts.append(
                    AlertIn(
                        fingerprint=fp, title=f"{kind} {name}: {msg[:120]}", severity=sev, source="k8sgpt",
                        namespace=ns or None, workload=text(r.get("parentObject"), 200) or obj, summary=msg,
                    )
                )
    return ParsedReport(scanner="k8sgpt", target=tgt, findings=findings, alerts=alerts, meta={"problems": d.get("problems"), "status": text(d.get("status"), 50)})
