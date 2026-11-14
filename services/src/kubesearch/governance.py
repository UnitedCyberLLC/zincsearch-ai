"""Risk acceptance and tool-upgrade requests: a person asks, a different person decides, everything is audited.

This is deliberately not the approvals table. Approvals release the two cluster actions an approver may allow (restart
a pod, scale a deployment) and nothing else. A governance request never touches the cluster:

- a risk_acceptance, once approved, sets one finding to `accepted` until `valid_until`, then it reopens;
- a tool_upgrade, once approved, is a recorded decision with instructions for a person to follow. Nothing is run.

The same rules as approvals hold here, in the repository layer so every caller gets them: the requester cannot decide
their own request, approving needs a reason, and a token needs the approve scope.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from psycopg.types.json import Jsonb

from . import db
from .config import Settings
from .repo import Conflict, Conn, Forbidden, NotFound
from .security import Identity

REASON_MIN = 10
UNUSABLE_FIX_MIN = 20  # a finding that HAS a fix needs a real explanation of why the fix cannot be used

_SNAPSHOT = ("scanner", "kind", "target", "component", "version", "vuln_id", "severity", "fixed_version", "title", "cluster")


def _expire(conn: Conn) -> None:
    """Lapse undecided requests, and end waivers whose date has passed (the finding reopens)."""
    conn.execute("UPDATE governance_requests SET status='expired' WHERE status='pending' AND request_expires_at <= now()")
    ended = conn.execute(
        "UPDATE governance_requests SET status='expired' WHERE kind='risk_acceptance' AND status='approved' AND valid_until <= now() RETURNING id, subject"
    ).fetchall()
    for r in ended:
        conn.execute("UPDATE findings SET status='open' WHERE fingerprint=%s AND status='accepted'", (r["subject"],))
        db.audit(conn, "system", "risk_acceptance.expired", "governance", r["id"], {"finding": r["subject"]})


def request_risk_acceptance(conn: Conn, fingerprint: str, reason: str, days: int, fix_unusable_reason: str | None,
                            who: Identity, settings: Settings) -> dict[str, Any]:
    reason = reason.strip()
    if len(reason) < REASON_MIN:
        raise Conflict(f"a risk acceptance needs a reason of at least {REASON_MIN} characters")
    if not 1 <= days <= settings.risk_acceptance_max_days:
        raise Conflict(f"a risk acceptance lasts 1 to {settings.risk_acceptance_max_days} days")
    f = conn.execute("SELECT * FROM findings WHERE fingerprint=%s", (fingerprint,)).fetchone()
    if not f:
        raise NotFound(f"finding {fingerprint[:12]}")
    if f["kind"] != "vulnerability":
        raise Conflict("only vulnerabilities can be risk-accepted")
    if f["scanner"] != "trivy":
        raise Conflict("risk-accept the Trivy finding; OWASP CVE Lite waivers come from the repository's waiver files")
    if f["status"] != "open":
        raise Conflict(f"the finding is {f['status']}, not open")
    has_fix = bool((f["fixed_version"] or "").strip())
    unusable = (fix_unusable_reason or "").strip()
    if has_fix and len(unusable) < UNUSABLE_FIX_MIN:
        raise Conflict(f"a fix exists ({f['fixed_version']}): upgrade, or explain in at least {UNUSABLE_FIX_MIN} characters why it cannot be used here")
    if conn.execute("SELECT 1 FROM governance_requests WHERE kind='risk_acceptance' AND subject=%s AND status IN ('pending','approved')", (fingerprint,)).fetchone():
        raise Conflict("this finding already has a pending or approved risk acceptance")
    # The snapshot is built here from the stored finding. The caller supplies only the reasons and the number of days.
    payload = {"finding": {k: f[k] for k in _SNAPSHOT}, "days": days, "has_fix": has_fix, "fix_unusable_reason": unusable or None}
    row = conn.execute(
        "INSERT INTO governance_requests (kind, subject, payload, reason, requested_by, requested_by_user, request_expires_at) "
        "VALUES ('risk_acceptance',%s,%s,%s,%s,%s,%s) RETURNING *",
        (fingerprint, Jsonb(payload), reason, who.actor, who.user, datetime.now(timezone.utc) + timedelta(hours=settings.approval_ttl_hours)),
    ).fetchone()
    assert row is not None
    db.audit(conn, who.actor, "risk_acceptance.request", "governance", row["id"], {"finding": fingerprint, "vuln": f["vuln_id"], "days": days})
    return row


def request_tool_upgrade(conn: Conn, tool: str, payload: dict[str, Any], reason: str, who: Identity, settings: Settings) -> dict[str, Any]:
    """`payload` (from, to, instructions) is built by the server from the tool registry, never taken from the caller."""
    reason = reason.strip()
    if len(reason) < 3:
        raise Conflict("an upgrade request needs a reason")
    if conn.execute("SELECT 1 FROM governance_requests WHERE kind='tool_upgrade' AND subject=%s AND status='pending'", (tool,)).fetchone():
        raise Conflict(f"an upgrade request for {tool} is already pending")
    row = conn.execute(
        "INSERT INTO governance_requests (kind, subject, payload, reason, requested_by, requested_by_user, request_expires_at) "
        "VALUES ('tool_upgrade',%s,%s,%s,%s,%s,%s) RETURNING *",
        (tool, Jsonb(payload), reason, who.actor, who.user, datetime.now(timezone.utc) + timedelta(hours=settings.approval_ttl_hours)),
    ).fetchone()
    assert row is not None
    db.audit(conn, who.actor, "tool_upgrade.request", "governance", row["id"], {"tool": tool, "from": payload.get("from"), "to": payload.get("to")})
    return row


def list_requests(conn: Conn, kind: str | None = None, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    _expire(conn)
    return conn.execute(
        "SELECT * FROM governance_requests WHERE (%(kind)s::text IS NULL OR kind = %(kind)s) AND (%(status)s::text IS NULL OR status = %(status)s) "
        "ORDER BY created_at DESC LIMIT %(limit)s",
        {"kind": kind, "status": status, "limit": min(limit, 500)},
    ).fetchall()


def get_request(conn: Conn, request_id: int) -> dict[str, Any]:
    _expire(conn)
    row = conn.execute("SELECT * FROM governance_requests WHERE id=%s", (request_id,)).fetchone()
    if not row:
        raise NotFound(f"request {request_id}")
    return row


def decide(conn: Conn, request_id: int, approve: bool, who: Identity, reason: str) -> dict[str, Any]:
    """Approve or reject a pending request, once, by someone other than its requester."""
    if not who.may_approve():
        raise Forbidden("this credential may not approve or reject requests")
    _expire(conn)
    cur = conn.execute("SELECT * FROM governance_requests WHERE id=%s FOR UPDATE", (request_id,)).fetchone()
    if not cur:
        raise NotFound(f"request {request_id}")
    if cur["status"] != "pending":
        raise Conflict(f"request {request_id} is already {cur['status']}")
    if cur["requested_by"] == who.actor or (cur["requested_by_user"] and cur["requested_by_user"] == who.user):
        raise Forbidden("the requester cannot decide their own request")
    if approve and len(reason.strip()) < 3:
        raise Conflict("approving needs a reason")
    valid_until = None
    if approve and cur["kind"] == "risk_acceptance":
        f = conn.execute("SELECT status FROM findings WHERE fingerprint=%s FOR UPDATE", (cur["subject"],)).fetchone()
        if not f or f["status"] != "open":  # it was fixed, resolved or accepted elsewhere while the request waited
            raise Conflict("the finding is no longer open; reject this request")
        valid_until = datetime.now(timezone.utc) + timedelta(days=int(cur["payload"]["days"]))
    row = conn.execute(
        "UPDATE governance_requests SET status=%s, decided_by=%s, decided_at=now(), decision_reason=%s, valid_until=%s WHERE id=%s RETURNING *",
        ("approved" if approve else "rejected", who.actor, reason.strip()[:1000], valid_until, request_id),
    ).fetchone()
    assert row is not None
    if valid_until is not None:
        conn.execute("UPDATE findings SET status='accepted' WHERE fingerprint=%s", (cur["subject"],))
    db.audit(conn, who.actor, f"{cur['kind']}.{'approve' if approve else 'reject'}", "governance", request_id,
             {"subject": cur["subject"], "reason": reason.strip()[:200], "valid_until": valid_until.isoformat() if valid_until else None})
    return row


def revoke(conn: Conn, request_id: int, who: Identity, reason: str) -> dict[str, Any]:
    """End an approved risk acceptance early; the finding reopens."""
    if not who.may_approve():
        raise Forbidden("this credential may not revoke risk acceptances")
    _expire(conn)
    cur = conn.execute("SELECT * FROM governance_requests WHERE id=%s AND kind='risk_acceptance' FOR UPDATE", (request_id,)).fetchone()
    if not cur:
        raise NotFound(f"risk acceptance {request_id}")
    if cur["status"] != "approved":
        raise Conflict(f"risk acceptance {request_id} is {cur['status']}, not approved")
    if len(reason.strip()) < 3:
        raise Conflict("revoking needs a reason")
    row = conn.execute("UPDATE governance_requests SET status='revoked', decision_reason=%s WHERE id=%s RETURNING *", (reason.strip()[:1000], request_id)).fetchone()
    conn.execute("UPDATE findings SET status='open' WHERE fingerprint=%s AND status='accepted'", (cur["subject"],))
    db.audit(conn, who.actor, "risk_acceptance.revoke", "governance", request_id, {"subject": cur["subject"], "reason": reason.strip()[:200]})
    assert row is not None
    return row
