"""Which fixable vulnerabilities are deferred, and for how long.

A finding with a fixed version is *actionable* when this project can fix it itself: an OS package in a first-party image, rebuilt
from images/<name>. Every other finding with a fix waits on someone else's release: a third-party image (a newer upstream
release is needed) or an application package inside a first-party derived image (ADR-044 forbids raising single packages). Those
are *deferred*: they leave the fixable counts and the alerts, stay listed, and are checked again after DEFER_DAYS.

The window starts when a finding is first deferred; a rescan does not restart it (repo.upsert_report keeps the first date).
Pure functions: no database, no cluster.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

DEFER_DAYS = 30
FIRST_PARTY = "localhost:32000/kubesearch-"


def reason(target: str, vuln_class: str | None, fixed_version: str | None) -> str | None:
    """Why the finding is deferred, or None when it is actionable (or has no fix at all)."""
    if not (fixed_version or "").strip():
        return None
    if not target.startswith(FIRST_PARTY):
        return "upstream-release"
    if vuln_class == "os-pkgs":
        return None
    return "application-package"


def window(now: datetime | None = None) -> dict[str, str]:
    now = now or datetime.now(timezone.utc)
    return {"since": now.isoformat(), "until": (now + timedelta(days=DEFER_DAYS)).isoformat()}


# SQL for "deferred right now": a deferral whose window has not ended. After `until` the finding counts as fixable again,
# which is the re-check: it needs a decision, a rollout, or a new window from `--recheck` of the patch agent.
ACTIVE_SQL = "coalesce((data->'deferred'->>'until')::timestamptz > now(), false)"
