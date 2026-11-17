"""Report parsers: every scanner's output becomes the same `ParsedReport`."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..models import ParsedReport
from . import cosign, cyclonedx, drift, grype, k8sgpt, owasp_cve_lite, trivy
from .common import ReportError

PARSERS: dict[str, Callable[[Any, str | None], ParsedReport]] = {
    "trivy": trivy.parse,
    "grype": grype.parse,
    "cyclonedx": cyclonedx.parse,
    "cosign": cosign.parse,
    "k8sgpt": k8sgpt.parse,
    "owasp-cve-lite": owasp_cve_lite.parse,
    "drift": drift.parse,
}


def parse_report(kind: str, report: Any, target: str | None = None) -> ParsedReport:
    try:
        parser = PARSERS[kind]
    except KeyError:
        raise ReportError(f"unknown report type {kind!r}; expected one of {', '.join(sorted(PARSERS))}") from None
    return parser(report, target)


__all__ = ["PARSERS", "ReportError", "parse_report"]
