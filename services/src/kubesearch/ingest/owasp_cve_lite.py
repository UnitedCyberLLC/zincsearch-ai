"""OWASP CVE Lite JSON (`owasp-cve-lite scan --format json`).

The tool does not scan on its own: it reads OSV and Trivy report files in the scanned repository and relabels their
entries, adding a mitigated/unmitigated status taken from the repository's waiver files. Its `heal` command only lists
the upgrades that are needed and changes nothing. So these findings largely overlap Trivy's; what this parser adds is
the waiver status and reason, which the Risk Acceptance screen shows. A finding the tool marks `mitigated` is stored
as `accepted`, with the waiver reason kept in `data`.
"""

from __future__ import annotations

from typing import Any

from ..models import FindingIn, ParsedReport
from .common import ReportError, as_dict, as_list, severity, text

DEFAULT_TARGET = "owasp-cve-lite"


def parse(report: Any, target: str | None = None) -> ParsedReport:
    d = as_dict(report, "owasp-cve-lite")
    if d.get("tool") != "owasp-cve-lite" or not isinstance(d.get("findings"), list):
        raise ReportError("owasp-cve-lite: not an OWASP CVE Lite report (expected tool and findings)")
    tgt = target or DEFAULT_TARGET
    findings: list[FindingIn] = []
    mitigated = 0
    for f in as_list(d.get("findings")):
        if not isinstance(f, dict):
            continue
        vuln_id = text(f.get("cve"), 100) or text(f.get("id"), 100)
        if not vuln_id:
            continue
        waived = str(f.get("status", "")).lower() == "mitigated"
        mitigated += waived
        findings.append(
            FindingIn(
                scanner="owasp-cve-lite", kind="vulnerability", target=tgt,
                component=text(f.get("package"), 200), version=text(f.get("installed"), 100),
                vuln_id=vuln_id, severity=severity(f.get("severity")),
                fixed_version=text(f.get("fixed_version"), 200),
                title=text(f.get("id"), 300),
                status="accepted" if waived else "open",
                data={
                    "advisory": text(f.get("id"), 100), "ecosystem": text(f.get("ecosystem"), 50),
                    "owasp_category": text(f.get("owasp_category"), 100), "mitre_attack": text(f.get("mitre_attack"), 50),
                    "mitre_atlas": text(f.get("mitre_atlas"), 50), "waived_in_repo": waived,
                    "waiver_reason": text(f.get("waiver_reason"), 500) if waived else None, "source": text(f.get("source"), 300),
                },
            )
        )
    summary = d.get("summary") if isinstance(d.get("summary"), dict) else {}
    return ParsedReport(
        scanner="owasp-cve-lite", target=tgt, findings=findings, tool_version=text(d.get("version"), 40),
        meta={"total": len(findings), "mitigated": mitigated, "status": text(summary.get("status"), 20)},
    )
