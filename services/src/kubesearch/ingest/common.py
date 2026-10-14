"""Shared helpers for report parsers."""

from __future__ import annotations

from typing import Any

from ..textutil import clean

SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "negligible": "info",
    "info": "info",
    "informational": "info",
    "unknown": "info",
    "none": "info",
}


class ReportError(ValueError):
    """The input is not a report this parser understands."""


def severity(value: Any) -> str:
    return SEVERITY_MAP.get(str(value or "").strip().lower(), "info")


def text(value: Any, limit: int = 500) -> str | None:
    s = clean(value, limit)
    return s or None


def as_dict(report: Any, what: str) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise ReportError(f"{what}: expected a JSON object")
    return report


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []
