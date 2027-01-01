"""Risk-based remediation timelines from CISA BOD 26-04, Table 1 ("Prioritizing Security Updates Based on Risk", 2026-06-10).

Four variables decide how fast a vulnerability must be fixed: is the asset publicly exposed, is the CVE in the KEV catalog,
can an adversary automate exploitation, and does exploitation give partial or total control. Severity labels and CVE counts
do not appear. Days are calendar days. The clock starts when CISA adds the CVE to the KEV or when this system first saw the
finding, whichever is first (Table 1, note 6).

Table 1 rows are (exposed, kev, automatable, impact) -> timeline. "upgrade" means the fix waits for the next scheduled
upgrade or rebuild (note 7).
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any

UPGRADE = "upgrade"
# (publicly exposed, in KEV, automatable, technical impact) -> (days or UPGRADE, forensic triage)
TABLE_1: dict[tuple[bool, bool, bool, str], tuple[int | str, bool]] = {
    (True, True, True, "total"): (3, True),
    (True, True, True, "partial"): (3, False),
    (True, True, False, "total"): (3, True),
    (True, True, False, "partial"): (14, False),
    (True, False, True, "total"): (3, False),
    (True, False, True, "partial"): (14, False),
    (True, False, False, "total"): (14, False),
    (True, False, False, "partial"): (60, False),
    (False, True, True, "total"): (3, True),
    (False, True, True, "partial"): (14, False),
    (False, True, False, "total"): (14, False),
    (False, True, False, "partial"): (14, False),
    (False, False, True, "total"): (60, False),
    (False, False, True, "partial"): (60, False),
    (False, False, False, "total"): (UPGRADE, False),
    (False, False, False, "partial"): (UPGRADE, False),
}

# Display order, most urgent first. The key is what the page groups by.
BANDS = ("3d_forensic", "3d", "14d", "60d", UPGRADE, "unassessed")


def band(days: int | str, forensic: bool) -> str:
    if days == UPGRADE:
        return UPGRADE
    return f"{days}d_forensic" if forensic else f"{days}d"


def _day(v: Any) -> date | None:
    if isinstance(v, datetime):
        return v.astimezone(timezone.utc).date()
    return v if isinstance(v, date) else None


def classify(exposed: bool, enrichment: dict[str, Any] | None, vuln_id: str | None, first_seen: Any, now: datetime | None = None) -> dict[str, Any]:
    """Table 1 verdict for one finding. enrichment is the vuln_enrichment row, or None when it has not been fetched.

    A CVE with no enrichment row is 'unassessed': KEV status is unknown, and guessing "not in KEV" would hide the worst case.
    A non-CVE id (for example a GHSA) cannot be in the KEV, so it is assessed with CISA's fallback for missing data.
    Where Vulnrichment has no value and the CVE is not in the KEV, CISA's FAQ says to assume automatable = no and technical
    impact = total. If it is in the KEV and the values are missing, this assumes the worst case (yes, total) and says so.
    """
    now = now or datetime.now(timezone.utc)
    is_cve = bool(vuln_id) and vuln_id.upper().startswith("CVE-")  # type: ignore[union-attr]
    if is_cve and enrichment is None:
        return {"band": "unassessed", "days": None, "forensic": False, "due": None, "overdue": False, "exposed": exposed,
                "kev": None, "automatable": None, "technical_impact": None, "assumed": ["kev", "automatable", "technical_impact"]}
    e = enrichment or {}
    kev = bool(e.get("kev"))
    assumed: list[str] = []
    automatable = e.get("automatable")
    impact = e.get("technical_impact")
    if automatable is None:
        automatable = "yes" if kev else "no"; assumed.append("automatable")
    if impact is None:
        impact = "total"; assumed.append("technical_impact")
    days, forensic = TABLE_1[(bool(exposed), kev, automatable == "yes", impact)]
    start = min([d for d in (_day(e.get("kev_added")), _day(first_seen)) if d is not None], default=None)
    due = None if days == UPGRADE or start is None else (start + timedelta(days=int(days)))
    return {"band": band(days, forensic), "days": None if days == UPGRADE else days, "forensic": forensic, "due": due.isoformat() if due else None,
            "overdue": bool(due and due < now.date()), "exposed": bool(exposed), "kev": kev, "automatable": automatable,
            "technical_impact": impact, "assumed": assumed}
