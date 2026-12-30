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

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_GROUPS_PER_CALL = 500
SELF_REASON_MIN = 20
_SNAPSHOT = ("scanner", "kind", "target", "component", "version", "vuln_id", "severity", "fixed_version", "title", "cluster")


def _fingerprints(row: dict[str, Any]) -> list[str]:
    """The findings a risk acceptance covers: one fingerprint, or the list a bulk (grouped) request carries."""
    return list(row["payload"].get("fingerprints") or [row["subject"]])


def _expire(conn: Conn) -> None:
    """Lapse undecided requests, and end waivers whose date has passed (the finding reopens)."""
    conn.execute("UPDATE governance_requests SET status='expired' WHERE status='pending' AND request_expires_at <= now()")
    ended = conn.execute(
        "UPDATE governance_requests SET status='expired' WHERE kind='risk_acceptance' AND status='approved' AND valid_until <= now() RETURNING id, subject, payload"
    ).fetchall()
    for r in ended:
        conn.execute("UPDATE findings SET status='open' WHERE fingerprint = ANY(%s) AND status='accepted'", (_fingerprints(r),))
        db.audit(conn, "system", "risk_acceptance.expired", "governance", r["id"], {"finding": r["subject"]})


AUTO_ACTOR = "policy:no-fix"
AUTO_PREFIX = "auto:no-fix:"
AUTO_REASON = "No fixed version exists, so the vulnerability is accepted automatically (no-fix policy). It reopens when a fix is published."


def sync_no_fix_acceptances(conn: Conn) -> dict[str, int]:
    """Keep one approved risk-acceptance record per (cluster, package) for the findings accepted because they have no fix.

    The findings are accepted at ingest (repo.upsert_report, marker `auto_accepted`). This gives them a record in the same
    table and shape as a person's bulk acceptance, decided by `policy:no-fix`, with no end date: it ends when the fix
    appears (the finding reopens and drops out of the group) or the finding disappears from the scan. A group with no
    findings left is expired. Safe to run repeatedly."""
    rows = conn.execute(
        "SELECT * FROM findings WHERE scanner IN ('trivy','grype') AND kind='vulnerability' AND status='accepted' AND data ? 'auto_accepted' "
        "AND coalesce(fixed_version,'') = ''").fetchall()
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for f in rows:
        groups.setdefault((f["cluster"] or "-", f["component"] or "-"), []).append(f)
    existing = {r["subject"]: r for r in conn.execute(
        "SELECT * FROM governance_requests WHERE kind='risk_acceptance' AND status='approved' AND subject LIKE %s", (AUTO_PREFIX + "%",)).fetchall()}
    created = updated = 0
    for (cl, comp), fs in sorted(groups.items()):
        subject = f"{AUTO_PREFIX}{cl}:{comp}"[:200]
        top = min(fs, key=lambda f: (_SEV_RANK.get(f["severity"], 9), f["vuln_id"] or ""))
        by_sev: dict[str, int] = {}
        for f in fs:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        payload = {"finding": {k: top[k] for k in _SNAPSHOT}, "days": 0, "has_fix": False, "fix_unusable_reason": None, "auto": "no_fix",
                   "fingerprints": sorted(f["fingerprint"] for f in fs),
                   "group": {"cluster": None if cl == "-" else cl, "component": comp, "count": len(fs), "by_severity": by_sev,
                             "images": sorted({f["target"] for f in fs})[:20]}}
        cur = existing.pop(subject, None)
        if cur is None:
            row = conn.execute(
                "INSERT INTO governance_requests (kind, subject, payload, reason, requested_by, status, decided_by, decided_at, decision_reason, request_expires_at) "
                "VALUES ('risk_acceptance',%s,%s,%s,%s,'approved',%s,now(),%s,now()) RETURNING id",
                (subject, Jsonb(payload), AUTO_REASON, AUTO_ACTOR, AUTO_ACTOR, AUTO_REASON)).fetchone()
            assert row is not None
            db.audit(conn, AUTO_ACTOR, "risk_acceptance.auto", "governance", row["id"], {"group": subject, "findings": len(fs)})
            created += 1
        elif cur["payload"] != payload:
            conn.execute("UPDATE governance_requests SET payload=%s WHERE id=%s", (Jsonb(payload), cur["id"]))
            updated += 1
    for cur in existing.values():  # no accepted no-fix findings left in this group
        conn.execute("UPDATE governance_requests SET status='expired' WHERE id=%s", (cur["id"],))
        db.audit(conn, AUTO_ACTOR, "risk_acceptance.expired", "governance", cur["id"], {"group": cur["subject"], "why": "no no-fix findings left"})
    return {"created": created, "updated": updated, "expired": len(existing)}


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


def request_bulk_risk_acceptance(conn: Conn, reason: str, days: int, who: Identity, settings: Settings, cluster: str | None = None,
                                 components: list[str] | None = None, fix_unusable_reason: str | None = None) -> dict[str, Any]:
    """One request per (cluster, package) for every open Trivy finding that cannot be patched, so an approver decides a
    few hundred groups, not thousands of rows. Findings WITH a fix are included only for packages the caller names and
    only with a written reason why the fix cannot be used (for example, it would break MicroK8s). The group's findings
    are read here from the database; the caller supplies the reasons, the scope and the number of days."""
    reason = reason.strip()
    if len(reason) < REASON_MIN:
        raise Conflict(f"a risk acceptance needs a reason of at least {REASON_MIN} characters")
    if not 1 <= days <= settings.risk_acceptance_max_days:
        raise Conflict(f"a risk acceptance lasts 1 to {settings.risk_acceptance_max_days} days")
    comps = sorted({c.strip() for c in (components or []) if c.strip()})
    unusable = (fix_unusable_reason or "").strip()
    with_fix = bool(unusable)
    if with_fix:
        if not comps:
            raise Conflict("accepting findings that have a fix needs the package names; it cannot cover everything")
        if len(unusable) < UNUSABLE_FIX_MIN:
            raise Conflict(f"explain in at least {UNUSABLE_FIX_MIN} characters why the fix cannot be used here")
    rows = conn.execute(
        "SELECT * FROM findings WHERE scanner='trivy' AND kind='vulnerability' AND status='open' "
        "AND (%(cl)s::text IS NULL OR cluster = %(cl)s) AND (%(co)s::text[] IS NULL OR component = ANY(%(co)s)) "
        "AND (%(fix)s OR coalesce(fixed_version,'') = '')",
        {"cl": cluster, "co": comps or None, "fix": with_fix}).fetchall()
    taken: set[str] = set()
    subjects: set[str] = set()
    for r in conn.execute("SELECT subject, payload FROM governance_requests WHERE kind='risk_acceptance' AND status IN ('pending','approved')").fetchall():
        subjects.add(r["subject"])
        taken.update(_fingerprints(r))
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for f in rows:
        if f["fingerprint"] not in taken:
            groups.setdefault((f["cluster"] or "-", f["component"] or "-"), []).append(f)
    created: list[dict[str, Any]] = []
    skipped = 0
    expires = datetime.now(timezone.utc) + timedelta(hours=settings.approval_ttl_hours)
    for (cl, comp), fs in sorted(groups.items()):
        subject = f"group:{cl}:{comp}{':fix' if with_fix else ''}"[:200]
        if subject in subjects or len(created) >= MAX_GROUPS_PER_CALL:
            skipped += 1
            continue
        top = min(fs, key=lambda f: _SEV_RANK.get(f["severity"], 9))
        by_sev: dict[str, int] = {}
        for f in fs:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        payload = {"finding": {k: top[k] for k in _SNAPSHOT}, "days": days, "has_fix": with_fix, "fix_unusable_reason": unusable or None,
                   "fingerprints": [f["fingerprint"] for f in fs],
                   "group": {"cluster": None if cl == "-" else cl, "component": comp, "count": len(fs), "by_severity": by_sev,
                             "images": sorted({f["target"] for f in fs})[:20]}}
        row = conn.execute(
            "INSERT INTO governance_requests (kind, subject, payload, reason, requested_by, requested_by_user, request_expires_at) "
            "VALUES ('risk_acceptance',%s,%s,%s,%s,%s,%s) RETURNING *",
            (subject, Jsonb(payload), reason, who.actor, who.user, expires)).fetchone()
        assert row is not None
        db.audit(conn, who.actor, "risk_acceptance.request", "governance", row["id"], {"group": subject, "findings": len(fs), "days": days})
        created.append(row)
    return {"created": len(created), "findings": sum(r["payload"]["group"]["count"] for r in created), "skipped_groups": skipped, "ids": [r["id"] for r in created]}


def request_tool_upgrade(conn: Conn, tool: str, payload: dict[str, Any], reason: str, who: Identity, settings: Settings) -> dict[str, Any]:
    """`payload` (from, to, instructions) is built by the server from the tool registry, never taken from the caller.

    ADR-059: an upgrade is reported, not approved. The record is created already decided by `policy:no-approval`, so it appears in
    the patch report with its steps and nobody has to approve it. Nothing is run."""
    reason = reason.strip() or "Upgrade steps reported (no approval needed, ADR-059)"
    if conn.execute("SELECT 1 FROM governance_requests WHERE kind='tool_upgrade' AND subject=%s AND payload->>'to'=%s AND status='approved'",
                    (tool, str(payload.get("to")))).fetchone():
        raise Conflict(f"the upgrade of {tool} to {payload.get('to')} is already reported")
    row = conn.execute(
        "INSERT INTO governance_requests (kind, subject, payload, reason, requested_by, requested_by_user, request_expires_at, status, decided_by, decided_at, decision_reason) "
        "VALUES ('tool_upgrade',%s,%s,%s,%s,%s,%s,'approved','policy:no-approval',now(),%s) RETURNING *",
        (tool, Jsonb(payload), reason[:1000], who.actor, who.user, datetime.now(timezone.utc) + timedelta(hours=settings.approval_ttl_hours),
         "ADR-059: patch and upgrade steps are reported, not approved"),
    ).fetchone()
    assert row is not None
    db.audit(conn, who.actor, "tool_upgrade.report", "governance", row["id"], {"tool": tool, "from": payload.get("from"), "to": payload.get("to"), "policy": "no-approval"})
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


def decide(conn: Conn, request_id: int, approve: bool, who: Identity, reason: str, allow_self: bool = False) -> dict[str, Any]:
    """Approve or reject a pending request, once, by someone other than its requester.

    allow_self (KUBESEARCH_ALLOW_SELF_APPROVAL, off by default) lets the requester decide their own request. It is for a
    single-operator setup; every such decision needs a reason of at least SELF_REASON_MIN characters and is audited as self_approved."""
    if not who.may_approve():
        raise Forbidden("this credential may not approve or reject requests")
    _expire(conn)
    cur = conn.execute("SELECT * FROM governance_requests WHERE id=%s FOR UPDATE", (request_id,)).fetchone()
    if not cur:
        raise NotFound(f"request {request_id}")
    if cur["status"] != "pending":
        raise Conflict(f"request {request_id} is already {cur['status']}")
    own = cur["requested_by"] == who.actor or bool(cur["requested_by_user"] and cur["requested_by_user"] == who.user)
    if own and not allow_self:
        raise Forbidden("the requester cannot decide their own request")
    if own and len(reason.strip()) < SELF_REASON_MIN:
        raise Conflict(f"deciding your own request needs a reason of at least {SELF_REASON_MIN} characters")
    if approve and len(reason.strip()) < 3:
        raise Conflict("approving needs a reason")
    valid_until = None
    if approve and cur["kind"] == "risk_acceptance":
        still_open = conn.execute("SELECT 1 FROM findings WHERE fingerprint = ANY(%s) AND status='open' FOR UPDATE", (_fingerprints(cur),)).fetchone()
        if not still_open:  # fixed, resolved or accepted elsewhere while the request waited
            raise Conflict("the finding is no longer open; reject this request")
        valid_until = datetime.now(timezone.utc) + timedelta(days=int(cur["payload"]["days"]))
    row = conn.execute(
        "UPDATE governance_requests SET status=%s, decided_by=%s, decided_at=now(), decision_reason=%s, valid_until=%s WHERE id=%s RETURNING *",
        ("approved" if approve else "rejected", who.actor, reason.strip()[:1000], valid_until, request_id),
    ).fetchone()
    assert row is not None
    if valid_until is not None:
        conn.execute("UPDATE findings SET status='accepted' WHERE fingerprint = ANY(%s) AND status='open'", (_fingerprints(cur),))
    db.audit(conn, who.actor, f"{cur['kind']}.{'approve' if approve else 'reject'}", "governance", request_id,
             {"subject": cur["subject"], "reason": reason.strip()[:200], "valid_until": valid_until.isoformat() if valid_until else None,
              "self_approved": own})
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
    conn.execute("UPDATE findings SET status='open' WHERE fingerprint = ANY(%s) AND status='accepted'", (_fingerprints(cur),))
    db.audit(conn, who.actor, "risk_acceptance.revoke", "governance", request_id, {"subject": cur["subject"], "reason": reason.strip()[:200]})
    assert row is not None
    return row


def retire_target(conn: Conn, target: str, reason: str, who: Identity, cluster: str | None = None, default_cluster: str = "") -> dict[str, Any]:
    """Close the Trivy findings of an image that no longer runs, so a replaced image stops counting as open.
    An ingest only closes findings for the image it scanned, so an image that was upgraded away is never swept. This is the
    explicit, audited way to retire it. It asserts a fact about the cluster (the image is gone), so it needs a credential that
    may approve, a reason, and it never touches another scanner's rows or an image that is still reported on another cluster."""
    if not who.may_approve():
        raise Forbidden("this credential may not retire an image")
    reason = reason.strip()
    if len(reason) < REASON_MIN:
        raise Conflict(f"retiring an image needs a reason of at least {REASON_MIN} characters")
    target = target.strip()
    if not target:
        raise Conflict("name the image to retire")
    # Without an explicit cluster, retire only on the configured one: a retire must never close findings on a cluster the
    # caller did not name, even when the same image is still reported there.
    scope = (cluster or "").strip() or default_cluster
    rows = conn.execute(
        "UPDATE findings SET status='resolved', resolved_at=now() WHERE scanner='trivy' AND kind='vulnerability' AND target=%s "
        "AND status IN ('open','accepted') AND coalesce(cluster, %s) = %s RETURNING fingerprint",
        (target, default_cluster, scope)).fetchall()
    if not rows:
        raise NotFound(f"open findings for image {target}")
    conn.execute(
        "UPDATE governance_requests SET status='expired' WHERE kind='risk_acceptance' AND status IN ('pending','approved') AND subject = ANY(%s)",
        ([r["fingerprint"] for r in rows],))
    db.audit(conn, who.actor, "inventory.retire", "image", target[:200], {"findings": len(rows), "cluster": scope, "reason": reason[:200]})
    return {"target": target, "retired": len(rows)}
