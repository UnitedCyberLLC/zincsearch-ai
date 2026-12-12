"""Keeps the agent's alerts from piling up: one alert per issue, and an alert nobody has seen for a while is resolved.

Neither step notifies. A merged duplicate or an expired alert is housekeeping, not news, so no channel hears about it.
Every change is written to the audit log.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from typing import Any

from psycopg import Connection
from psycopg.types.json import Jsonb

from . import db

Conn = Connection[dict[str, Any]]

STALE_AGENT_HOURS = 48
AGENT_ACTOR = "agent:hygiene"
_SEV = "array_position(ARRAY['info','low','medium','high','critical'], severity)"


def issue_key(namespace: str | None, headline: str) -> str:
    """The same issue gets the same key however the model punctuates or capitalizes the headline."""
    words = re.sub(r"[\W_]+", " ", unicodedata.normalize("NFKC", headline).casefold()).strip()
    words = words or headline  # a headline with no letters or digits keeps its own identity
    return "agent:" + hashlib.sha256(f"{namespace or ''}|{words}".encode()).hexdigest()[:32]


def _union(lists: Any) -> list[Any]:
    """Distinct entries of several JSON lists, first occurrence first."""
    out: list[Any] = []
    for items in lists:
        for item in items or []:
            if item not in out:
                out.append(item)
    return out


def resolve_stale(conn: Conn, hours: int = STALE_AGENT_HOURS, actor: str = AGENT_ACTOR) -> int:
    """Resolve open agent alerts not seen for `hours`. Returns how many."""
    rows = conn.execute(
        "UPDATE alerts SET status='resolved', updated_at=now() WHERE source='agent' AND status IN ('open','acknowledged') "
        "AND last_seen < now() - make_interval(hours => %s) RETURNING id",
        (hours,),
    ).fetchall()
    for r in rows:
        db.audit(conn, actor, "alert.status", "alert", r["id"], {"status": "resolved", "reason": f"not seen for {hours}h"})
    return len(rows)


def merge_duplicates(conn: Conn, actor: str = AGENT_ACTOR) -> dict[str, int]:
    """Fold open agent alerts that describe one issue (same namespace, same headline) into the most recently seen one.

    The survivor takes the summed count, the earliest first_seen and the highest severity, and the key the agent now
    computes, so the next pass lands on it. The others are resolved, not deleted, with a pointer to the survivor.
    """
    alerts = conn.execute(
        "SELECT id, title, namespace, severity, status, count, first_seen, last_seen, evidence, threat FROM alerts "
        "WHERE source='agent' AND status IN ('open','acknowledged') ORDER BY last_seen DESC, id DESC"
    ).fetchall()
    groups: dict[str, list[dict[str, Any]]] = {}
    for a in alerts:
        groups.setdefault(issue_key(a["namespace"], a["title"]), []).append(a)
    merged = rekeyed = 0
    order = ["info", "low", "medium", "high", "critical"]
    for key, rows in groups.items():
        keep, rest = rows[0], rows[1:]
        taken = {r["id"] for r in rest}
        if rest:
            sev = max((r["severity"] for r in rows), key=order.index)
            conn.execute(
                "UPDATE alerts SET status='resolved', updated_at=now() WHERE id = ANY(%s)", (sorted(taken),)
            )
            for r in rest:
                db.audit(conn, actor, "alert.merge", "alert", r["id"], {"into": keep["id"]})
            # The survivor stays open if any merged alert was open, and keeps every distinct evidence and technique entry.
            status = "open" if any(r["status"] == "open" for r in rows) else keep["status"]
            conn.execute(
                "UPDATE alerts SET count=%s, first_seen=%s, severity=%s, status=%s, evidence=%s, threat=%s, updated_at=now() WHERE id=%s",
                (sum(r["count"] for r in rows), min(r["first_seen"] for r in rows), sev, status,
                 Jsonb(_union(r["evidence"] for r in rows)), Jsonb(_union(r["threat"] for r in rows)), keep["id"]),
            )
            merged += len(rest)
        # Free the key from any resolved alert that holds it, then take it.
        conn.execute("UPDATE alerts SET fingerprint = fingerprint || ':old' || id WHERE fingerprint=%s AND id <> %s", (key, keep["id"]))
        n = conn.execute("UPDATE alerts SET fingerprint=%s WHERE id=%s AND fingerprint <> %s", (key, keep["id"], key)).rowcount
        rekeyed += n
    return {"merged": merged, "rekeyed": rekeyed}


def retire_v1_alerts(conn: Conn, actor: str = AGENT_ACTOR) -> int:
    """Quietly resolve alerts keyed by an old fingerprint scheme (k8sgpt without 'k8sgpt:v2:', cosign per image).

    The new scheme gives the same finding a new key, so the old alert would otherwise stay open for ever beside it.
    """
    rows = conn.execute(
        "UPDATE alerts SET status='resolved', updated_at=now() WHERE status IN ('open','acknowledged') AND "
        "((source='k8sgpt' AND fingerprint NOT LIKE 'k8sgpt:v2:%') OR "
        " (source='cosign' AND fingerprint LIKE 'cosign:unsigned:%' AND fingerprint NOT LIKE '%|%')) RETURNING id"
    ).fetchall()
    for r in rows:
        db.audit(conn, actor, "alert.status", "alert", r["id"], {"status": "resolved", "reason": "fingerprint scheme changed"})
    return len(rows)


def tidy(conn: Conn) -> dict[str, int]:
    """One pass: retire old-scheme alerts, fold duplicates, then expire what is old."""
    out = {"retired_v1": retire_v1_alerts(conn)}
    out.update(merge_duplicates(conn))
    out["resolved_stale"] = resolve_stale(conn)
    return out
