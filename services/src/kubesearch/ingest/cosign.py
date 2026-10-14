"""Cosign verification results.

Accepts the JSON `cosign verify` prints on success (an array of signature payloads), or an envelope
`{"image": "...", "verified": false, "error": "..."}` for a failed or recorded check.
"""

from __future__ import annotations

from typing import Any

from ..models import AlertIn, FindingIn, ParsedReport
from .common import ReportError, as_list, text


def parse(report: Any, target: str | None = None) -> ParsedReport:
    if isinstance(report, dict) and "image" in report:
        image = text(report.get("image"), 300)
        verified = bool(report.get("verified"))
        err = text(report.get("error"), 300)
        sigs = len(as_list(report.get("signatures")))
        checked_at = text(report.get("checked_at"), 40)
    elif isinstance(report, list) and report and all(isinstance(x, dict) for x in report):
        refs = {text((x.get("critical") or {}).get("identity", {}).get("docker-reference"), 300) for x in report if isinstance(x.get("critical"), dict)}
        digests = {text((x.get("critical") or {}).get("image", {}).get("docker-manifest-digest"), 100) for x in report if isinstance(x.get("critical"), dict)}
        refs.discard(None), digests.discard(None)
        if not refs:
            raise ReportError("cosign: not a `cosign verify` result (no critical.identity)")
        image = target or sorted(refs)[0]
        if digests:
            image = f"{image}@{sorted(digests)[0]}"
        verified, err, sigs, checked_at = True, None, len(report), None
    else:
        raise ReportError("cosign: expected a `cosign verify` JSON array or an {image, verified} object")
    image = target or image
    if not image:
        raise ReportError("cosign: no image; pass ?target=")

    sev = "info" if verified else "high"
    title = f"Signature verified ({sigs} signature(s))" if verified else f"Signature verification FAILED: {err or 'no valid signature'}"
    finding = FindingIn(
        scanner="cosign", kind="signature", target=image, component=image, severity=sev, title=title,
        data={"verified": verified, "signatures": sigs, "checked_at": checked_at},
    )
    alerts = []
    if not verified:
        alerts.append(
            AlertIn(
                fingerprint=f"cosign:unsigned:{image}", title=f"Unsigned or invalid image signature: {image}", severity="high",
                source="cosign", summary=err or "No valid cosign signature was found for this image.",
            )
        )
    return ParsedReport(scanner="cosign", target=image, findings=[finding], alerts=alerts, meta={"verified": verified})
