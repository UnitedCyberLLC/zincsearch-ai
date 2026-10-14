"""Grype JSON (`grype <target> -o json`)."""

from __future__ import annotations

from typing import Any

from ..models import FindingIn, ParsedReport
from .common import ReportError, as_dict, as_list, severity, text


def _target(d: dict[str, Any]) -> str | None:
    src = d.get("source")
    if isinstance(src, dict):
        t = src.get("target")
        if isinstance(t, dict):
            return text(t.get("userInput") or t.get("imageID") or t.get("path"), 300)
        if isinstance(t, str):
            return text(t, 300)
    return None


def parse(report: Any, target: str | None = None) -> ParsedReport:
    d = as_dict(report, "grype")
    if "matches" not in d:
        raise ReportError("grype: not a Grype JSON report (no matches)")
    tgt = target or _target(d)
    if not tgt:
        raise ReportError("grype: no source target; pass ?target=")
    findings: list[FindingIn] = []
    for m in as_list(d.get("matches")):
        if not isinstance(m, dict):
            continue
        vuln, art = m.get("vulnerability") or {}, m.get("artifact") or {}
        if not isinstance(vuln, dict) or not vuln.get("id"):
            continue
        fix = vuln.get("fix") if isinstance(vuln.get("fix"), dict) else {}
        versions = [str(v) for v in as_list(fix.get("versions"))]
        findings.append(
            FindingIn(
                scanner="grype", kind="vulnerability", target=tgt,
                component=text(art.get("name"), 200), version=text(art.get("version"), 100),
                vuln_id=text(vuln.get("id"), 100), severity=severity(vuln.get("severity")),
                fixed_version=text(", ".join(versions), 200),
                title=text(vuln.get("description"), 300),
                data={"purl": text(art.get("purl"), 300), "fix_state": text(fix.get("state"), 50), "type": text(art.get("type"), 50)},
            )
        )
    return ParsedReport(scanner="grype", target=tgt, findings=findings, meta={"vulnerabilities": len(findings)})
