"""CycloneDX BOM (1.4 to 1.7). An SBOM becomes one `sbom` finding plus any vulnerabilities it carries (VEX)."""

from __future__ import annotations

import re
from typing import Any

from ..models import FindingIn, ParsedReport
from .common import ReportError, as_dict, as_list, severity, text

_SPEC = re.compile(r"^1\.[4-9]$")
_HASH_LEN = {"sha-256": 64, "sha-384": 96, "sha-512": 128, "sha3-256": 64, "sha3-384": 96, "sha3-512": 128}


def coverage(bom: dict[str, Any]) -> dict[str, Any]:
    """How complete the component data is. A summary, not a conformance verdict."""
    comps = [c for c in as_list(bom.get("components")) if isinstance(c, dict)]
    n = len(comps)

    def share(pred) -> int:
        return sum(1 for c in comps if pred(c))

    declared_unknown = lambda c, field: field in next(  # noqa: E731
        (p.get("value", "") for p in as_list(c.get("properties")) if isinstance(p, dict) and p.get("name") == "kubesearch:unknown"), ""
    ).split(",")
    return {
        "components": n,
        "with_version": share(lambda c: bool(c.get("version"))),
        "with_identifier": share(lambda c: any(c.get(k) for k in ("purl", "cpe", "swid", "swhid", "omniborId"))),
        "with_license": share(lambda c: bool(c.get("licenses"))),
        "with_producer": share(lambda c: bool(c.get("manufacturer") or c.get("supplier") or c.get("authors") or c.get("author"))),
        "with_hash": share(lambda c: any(isinstance(h, dict) and str(h.get("alg", "")).lower() in _HASH_LEN for h in as_list(c.get("hashes")))),
        "declared_unknown_hash": share(lambda c: declared_unknown(c, "hash")),
        "signed": isinstance(bom.get("signature"), dict),
    }


def parse(report: Any, target: str | None = None) -> ParsedReport:
    d = as_dict(report, "cyclonedx")
    if d.get("bomFormat") != "CycloneDX":
        raise ReportError("cyclonedx: bomFormat is not CycloneDX")
    spec = str(d.get("specVersion", ""))
    if not _SPEC.match(spec):
        raise ReportError(f"cyclonedx: specVersion {spec!r} is not supported (1.4 to 1.9)")
    md = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
    root = md.get("component") if isinstance(md.get("component"), dict) else {}
    tgt = target or "@".join(x for x in (text(root.get("name"), 200), text(root.get("version"), 100)) if x)
    if not tgt:
        raise ReportError("cyclonedx: no metadata.component name; pass ?target=")

    cov = coverage(d)
    findings = [
        FindingIn(
            scanner="cyclonedx", kind="sbom", target=tgt, component=text(root.get("name"), 200), version=text(root.get("version"), 100),
            severity="info", title=f"SBOM received: {cov['components']} components (CycloneDX {spec})",
            data={**cov, "spec_version": spec, "serial_number": text(d.get("serialNumber"), 100), "bom_version": d.get("version")},
        )
    ]
    by_ref = {c.get("bom-ref"): c for c in as_list(d.get("components")) if isinstance(c, dict) and c.get("bom-ref")}
    for v in as_list(d.get("vulnerabilities")):
        if not isinstance(v, dict) or not v.get("id"):
            continue
        ratings = [r for r in as_list(v.get("ratings")) if isinstance(r, dict)]
        sev = max((severity(r.get("severity")) for r in ratings), key=lambda s: ["info", "low", "medium", "high", "critical"].index(s), default="info")
        state = (v.get("analysis") or {}).get("state") if isinstance(v.get("analysis"), dict) else None
        accepted = state in ("not_affected", "false_positive", "resolved", "resolved_with_pedigree")
        affects = [a.get("ref") for a in as_list(v.get("affects")) if isinstance(a, dict)] or [None]
        for ref in affects:
            comp = by_ref.get(ref, {})
            findings.append(
                FindingIn(
                    scanner="cyclonedx", kind="vulnerability", target=tgt, component=text(comp.get("name") or ref, 200),
                    version=text(comp.get("version"), 100), vuln_id=text(v.get("id"), 100), severity=sev,
                    title=text(v.get("description"), 300), status="accepted" if accepted else "open",
                    data={"vex_state": text(state, 50), "purl": text(comp.get("purl"), 300)},
                )
            )
    return ParsedReport(scanner="cyclonedx", target=tgt, findings=findings, meta={**cov, "vulnerabilities": len(findings) - 1})
