"""Trivy JSON (`trivy image|fs|config|k8s --format json`), schema version 2."""

from __future__ import annotations

from typing import Any

from ..models import FindingIn, ParsedReport
from .common import ReportError, as_dict, as_list, severity, text


def _results(results: list[Any], base: str, out: list[FindingIn], counts: dict[str, int], os_name: str | None = None) -> None:
    for res in results:
        if not isinstance(res, dict):
            continue
        target = text(res.get("Target"), 300) or base
        for v in as_list(res.get("Vulnerabilities")):
            if not isinstance(v, dict) or not v.get("VulnerabilityID"):
                continue
            out.append(
                FindingIn(
                    scanner="trivy", kind="vulnerability", target=base if base != target and base else target,
                    component=text(v.get("PkgName"), 200), version=text(v.get("InstalledVersion"), 100),
                    vuln_id=text(v.get("VulnerabilityID"), 100), severity=severity(v.get("Severity")),
                    fixed_version=text(v.get("FixedVersion"), 200), title=text(v.get("Title"), 300),
                    data={"layer": target, "url": text(v.get("PrimaryURL"), 300), "class": text(res.get("Class"), 50),
                          **({"os": os_name} if os_name else {})},
                )
            )
            counts["vulnerabilities"] += 1
        for m in as_list(res.get("Misconfigurations")):
            if not isinstance(m, dict) or not m.get("ID"):
                continue
            if str(m.get("Status", "FAIL")).upper() == "PASS":
                continue
            out.append(
                FindingIn(
                    scanner="trivy", kind="misconfiguration", target=base or target,
                    component=target, vuln_id=text(m.get("ID"), 100), severity=severity(m.get("Severity")),
                    title=text(m.get("Title"), 300),
                    data={"message": text(m.get("Message"), 500), "resolution": text(m.get("Resolution"), 500)},
                )
            )
            counts["misconfigurations"] += 1
        # A secret finding carries the secret in its match text. Count it, never store it.
        n_secrets = len(as_list(res.get("Secrets")))
        if n_secrets:
            counts["secrets"] += n_secrets
            out.append(
                FindingIn(
                    scanner="trivy", kind="misconfiguration", target=base or target, component=target,
                    vuln_id="trivy-secret", severity="high",
                    title=f"{n_secrets} secret(s) detected in {target} (values not stored)",
                    data={"count": n_secrets},
                )
            )


def parse(report: Any, target: str | None = None) -> ParsedReport:
    d = as_dict(report, "trivy")
    findings: list[FindingIn] = []
    counts = {"vulnerabilities": 0, "misconfigurations": 0, "secrets": 0}
    if "Resources" in d:  # `trivy k8s` cluster report
        name = text(d.get("ClusterName"), 100) or "cluster"
        for r in as_list(d.get("Resources")):
            if not isinstance(r, dict):
                continue
            base = "/".join(x for x in (text(r.get("Kind"), 50), text(r.get("Namespace"), 100), text(r.get("Name"), 200)) if x)
            _results(as_list(r.get("Results")), base, findings, counts)
        tgt = target or f"k8s:{name}"
    elif "Results" in d or "ArtifactName" in d:
        tgt = target or text(d.get("ArtifactName"), 300)
        if not tgt:
            raise ReportError("trivy: no ArtifactName; pass ?target=")
        md = d.get("Metadata") if isinstance(d.get("Metadata"), dict) else {}
        distro = md.get("OS") if isinstance(md.get("OS"), dict) else {}
        os_name = " ".join(x for x in (text(distro.get("Family"), 50), text(distro.get("Name"), 50)) if x) or None
        _results(as_list(d.get("Results")), tgt, findings, counts, os_name)
    else:
        raise ReportError("trivy: not a Trivy JSON report (no Results or Resources)")
    if target and "Resources" not in d:
        for f in findings:
            f.target = target
    return ParsedReport(scanner="trivy", target=tgt or "unknown", findings=findings, meta={**counts, "artifact_type": text(d.get("ArtifactType"), 50)})
