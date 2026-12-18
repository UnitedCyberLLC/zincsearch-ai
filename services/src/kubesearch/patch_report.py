"""The patch and upgrade report: what was fixed, what can be fixed, and what to upgrade. It replaces the approval queue (ADR-059).

Read-only. The counts use the same keys as the Overview tiles, so the report and the console never disagree.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from . import briefing, tools
from .repo import Conn


def build(conn: Conn, days: int = 7) -> dict[str, Any]:
    days = min(max(days, 1), 90)
    facts = briefing.load_facts(conn)
    steward = conn.execute(
        "SELECT at, action, subject_id, detail FROM audit_log WHERE actor = 'agent:steward' AND at > now() - make_interval(days => %s) ORDER BY at DESC LIMIT 100",
        (days,)).fetchall()
    retired = [{"at": r["at"], "image": r["subject_id"], "findings": (r["detail"] or {}).get("findings")} for r in steward if r["action"] == "inventory.retire_stale"]
    reopened = sum(int((r["detail"] or {}).get("findings") or 0) for r in steward if r["action"] == "findings.reopen_fixable")
    integrations = []
    for t in tools.list_tools(conn):
        reported = conn.execute(
            "SELECT id, decided_at, payload->>'to' AS to_version FROM governance_requests WHERE kind='tool_upgrade' AND subject=%s AND status='approved' "
            "ORDER BY id DESC LIMIT 1", (t["id"],)).fetchone()
        integrations.append({"tool": t["id"], "name": t.get("name"), "installed": t.get("installed"), "latest": t.get("latest"), "status": t["status"],
                             "needs_upgrade": t["status"] in ("update", "major_upgrade"), "steps_reported": dict(reported) if reported else None})
    return {
        "generated_at": datetime.now(timezone.utc), "window_days": days, "policy": "ADR-059: patches and upgrades are reported, not approved",
        "vulnerabilities": {k: facts["vuln"].get(k) for k in ("cves", "critical", "cves_with_fix", "fixable", "deferred", "images")},
        "top_images": [{"image": n, "findings": c} for n, c in facts["top_images"]],
        "steward": {"images_retired": retired, "reopened_fixable": reopened},
        "integrations": integrations,
        "integrations_needing_upgrade": sum(1 for i in integrations if i["needs_upgrade"]),
    }
