"""Data access. Every mutation is audited in the same transaction."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import psycopg
from psycopg.types.json import Jsonb
from pydantic import TypeAdapter

from . import actions, briefing as briefing_lines, db, deferral, notify, risk
from .config import Settings, get_settings
from .update_notes import note_for
from .security import Identity
from .kube import Kube
from .models import SEVERITY_ORDER, Action, AlertIn, ParsedReport, ProposalIn

Conn = psycopg.Connection[dict[str, Any]]
_ACTION = TypeAdapter(Action)


def like(q: str) -> str:
    """A LIKE pattern matching q literally (ILIKE ... ESCAPE '\\'): % and _ typed by a user are not wildcards."""
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class NotFound(LookupError):
    pass


class Conflict(RuntimeError):
    pass


class Forbidden(PermissionError):
    pass


# ------------------------------------------------------------------ alerts
def upsert_alert(conn: Conn, a: AlertIn, actor: str) -> tuple[int, bool]:
    before = conn.execute("SELECT severity, status FROM alerts WHERE fingerprint=%s FOR UPDATE", (a.fingerprint,)).fetchone()
    row = conn.execute(
        """
        INSERT INTO alerts (fingerprint, title, severity, source, namespace, workload, summary, evidence, threat, status)
        VALUES (%(fp)s, %(title)s, %(sev)s, %(src)s, %(ns)s, %(wl)s, %(summary)s, %(ev)s, %(threat)s,
                CASE WHEN %(hold)s THEN 'suppressed' ELSE 'open' END)
        ON CONFLICT (fingerprint) DO UPDATE SET
            last_seen = now(), updated_at = now(), count = alerts.count + 1, missed = 0,
            -- A cosign alert's severity and title follow the latest check (an accepted risk lowers it, its expiry raises it).
            title = CASE WHEN alerts.source = 'cosign' THEN EXCLUDED.title ELSE alerts.title END,
            severity = CASE WHEN alerts.source = 'cosign' THEN EXCLUDED.severity
                            WHEN array_position(ARRAY['info','low','medium','high','critical'], EXCLUDED.severity)
                               > array_position(ARRAY['info','low','medium','high','critical'], alerts.severity)
                            THEN EXCLUDED.severity ELSE alerts.severity END,
            summary = COALESCE(EXCLUDED.summary, alerts.summary),
            evidence = CASE WHEN jsonb_array_length(EXCLUDED.evidence) > 0 THEN EXCLUDED.evidence ELSE alerts.evidence END,
            threat = CASE WHEN jsonb_array_length(EXCLUDED.threat) > 0 THEN EXCLUDED.threat ELSE alerts.threat END,
            status = CASE WHEN alerts.status = 'resolved' THEN (CASE WHEN %(hold)s THEN 'suppressed' ELSE 'open' END) ELSE alerts.status END,
            -- A held alert that comes back restarts its grace period.
            first_seen = CASE WHEN alerts.status = 'resolved' AND %(hold)s THEN now() ELSE alerts.first_seen END
        RETURNING id, (xmax = 0) AS inserted
        """,
        {"fp": a.fingerprint, "title": a.title[:300], "sev": a.severity, "src": a.source, "ns": a.namespace, "wl": a.workload,
         "summary": a.summary, "ev": Jsonb(a.evidence), "threat": Jsonb(a.threat), "hold": a.hold},
    ).fetchone()
    assert row is not None
    if row["inserted"]:
        db.audit(conn, actor, "alert.create", "alert", row["id"], {"source": a.source, "severity": a.severity})
    after = conn.execute("SELECT * FROM alerts WHERE id=%s", (row["id"],)).fetchone()
    assert after is not None
    if a.hold and after["status"] == "suppressed":
        pass  # held back: promote_held() notifies once it has outlived the grace period
    elif before is None:
        notify.enqueue(conn, get_settings(), after, "firing")
    elif before["status"] == "resolved":
        notify.enqueue(conn, get_settings(), after, "reopened")
    elif SEVERITY_ORDER[after["severity"]] > SEVERITY_ORDER[before["severity"]]:
        notify.enqueue(conn, get_settings(), after, "escalated")
    return row["id"], row["inserted"]


def list_alerts(conn: Conn, status: str | None = None, severity: str | None = None, q: str | None = None, limit: int = 50, offset: int = 0) -> dict[str, Any]:
    where, args = ["TRUE"], {}
    if status:
        where.append("status = %(status)s"); args["status"] = status
    if severity:
        where.append("severity = %(severity)s"); args["severity"] = severity
    if q:
        where.append("(title ILIKE %(q)s ESCAPE '\\' OR summary ILIKE %(q)s ESCAPE '\\' OR namespace ILIKE %(q)s ESCAPE '\\' OR workload ILIKE %(q)s ESCAPE '\\')"); args["q"] = like(q)
    sql = " AND ".join(where)
    total = conn.execute(f"SELECT count(*) AS n FROM alerts WHERE {sql}", args).fetchone()["n"]  # type: ignore[index]
    rows = conn.execute(
        f"SELECT * FROM alerts WHERE {sql} ORDER BY array_position(ARRAY['critical','high','medium','low','info'], severity), last_seen DESC LIMIT %(limit)s OFFSET %(offset)s",
        {**args, "limit": min(limit, 200), "offset": offset},
    ).fetchall()
    return {"total": total, "items": rows}


def get_alert(conn: Conn, alert_id: int) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM alerts WHERE id=%s", (alert_id,)).fetchone()
    if not row:
        raise NotFound(f"alert {alert_id}")
    row["approvals"] = conn.execute("SELECT id, status, level, action, created_at FROM approvals WHERE alert_id=%s ORDER BY id DESC", (alert_id,)).fetchall()
    row["summaries"] = conn.execute(
        "SELECT id, window_start, window_end, summary, model, created_at FROM incident_summaries WHERE alert_id=%s ORDER BY id DESC LIMIT 5", (alert_id,)
    ).fetchall()
    return row


def set_alert_status(conn: Conn, alert_id: int, status: str, actor: str) -> dict[str, Any]:
    row = conn.execute("UPDATE alerts SET status=%s, updated_at=now() WHERE id=%s RETURNING *", (status, alert_id)).fetchone()
    if not row:
        raise NotFound(f"alert {alert_id}")
    db.audit(conn, actor, "alert.status", "alert", alert_id, {"status": status})
    if status == "resolved":
        notify.enqueue(conn, get_settings(), row, "resolved")
    return row


# ------------------------------------------------------------------ findings
def upsert_report(conn: Conn, parsed: ParsedReport, actor: str, source: str = "ingest") -> dict[str, Any]:
    """Store a report. It is treated as the complete picture of (scanner, target): findings that
    disappeared from it are marked resolved."""
    inserted = updated = 0
    fps: list[str] = []
    for f in parsed.findings:
        if parsed.cluster and not f.cluster:
            f.cluster = parsed.cluster  # before the fingerprint, which includes it
        fp = f.fingerprint
        fps.append(fp)
        data = dict(f.data)
        if f.scanner == "trivy" and f.kind == "vulnerability" and (why := deferral.reason(f.target, data.get("class"), f.fixed_version)):
            data["deferred"] = {"reason": why, **deferral.window()}
        status = f.status
        if f.scanner in ("trivy", "grype") and f.kind == "vulnerability" and not f.fixed_version:
            # Nothing to upgrade to: accepted automatically, and marked so a later fix (or disappearance) undoes it.
            status, data["auto_accepted"] = "accepted", "no_fix"
        row = conn.execute(
            """
            INSERT INTO findings (fingerprint, scanner, kind, target, component, version, vuln_id, severity, fixed_version, title, status, data, source, cluster)
            VALUES (%(fp)s,%(scanner)s,%(kind)s,%(target)s,%(component)s,%(version)s,%(vuln)s,%(sev)s,%(fixed)s,%(title)s,%(status)s,%(data)s,%(source)s,%(cluster)s)
            ON CONFLICT (fingerprint) DO UPDATE SET
                last_seen = now(), severity = EXCLUDED.severity, fixed_version = EXCLUDED.fixed_version, title = EXCLUDED.title,
                -- A deferral window starts when the finding is first deferred; a rescan keeps that date and moves `until` with it.
                data = CASE WHEN EXCLUDED.data ? 'deferred' THEN jsonb_set(jsonb_set(EXCLUDED.data, '{deferred,since}',
                              to_jsonb(coalesce(findings.data->'deferred'->>'since', EXCLUDED.data->'deferred'->>'since'))), '{deferred,until}',
                              to_jsonb(((coalesce(findings.data->'deferred'->>'since', EXCLUDED.data->'deferred'->>'since'))::timestamptz
                                        + make_interval(days => %(defer_days)s))::text))
                            ELSE EXCLUDED.data END
                       -- An acceptance a person approved must not turn into an automatic one, or a new fix would override it.
                       - CASE WHEN findings.status = 'accepted' AND NOT findings.data ? 'auto_accepted' THEN 'auto_accepted' ELSE '' END,
                source = EXCLUDED.source,
                -- OWASP CVE Lite entries mirror the repository's waiver file on every ingest, so removing a waiver there
                -- reopens the finding. Otherwise an ingest accepts only vulnerabilities with no fix (and reopens them once one
                -- exists); accepting anything else takes an approved request.
                status = CASE WHEN findings.scanner = 'owasp-cve-lite' THEN EXCLUDED.status
                              WHEN EXCLUDED.data ? 'auto_accepted' THEN 'accepted'
                              WHEN findings.status = 'resolved' OR findings.data ? 'auto_accepted' THEN 'open' ELSE findings.status END,
                resolved_at = CASE WHEN findings.status = 'resolved' THEN NULL ELSE findings.resolved_at END
            RETURNING (xmax = 0) AS inserted
            """,
            {"fp": fp, "scanner": f.scanner, "kind": f.kind, "target": f.target, "component": f.component, "version": f.version,
             "vuln": f.vuln_id, "sev": f.severity, "fixed": f.fixed_version, "title": f.title, "status": status,
             "data": Jsonb(data), "source": source, "cluster": f.cluster, "defer_days": deferral.DEFER_DAYS},
        ).fetchone()
        inserted += 1 if row and row["inserted"] else 0
        updated += 0 if row and row["inserted"] else 1
    # A report that says it is incomplete (Radar returned fewer issues than it matched) cannot say what has gone away.
    complete = parsed.meta.get("complete", True) is not False
    resolved = conn.execute(
        # Scoped to this report's cluster, so one cluster's report never closes another's findings. Rows stored before
        # clusters existed (NULL) are replaced by the first report that names a cluster.
        "UPDATE findings SET status='resolved', resolved_at=now() WHERE scanner=%s AND target=%s AND (status='open' OR (status='accepted' AND (scanner='owasp-cve-lite' OR data ? 'auto_accepted'))) AND source=%s "
        "AND (cluster IS NULL OR cluster = %s) AND NOT (fingerprint = ANY(%s))",
        (parsed.scanner, parsed.target, source, parsed.cluster, fps),
    ).rowcount if complete else 0
    alert_ids = []
    for a in parsed.alerts:
        alert_ids.append(upsert_alert(conn, a, actor)[0])
    if parsed.scanner == "radar" and complete:
        _radar_housekeeping(conn, parsed, [a.fingerprint for a in parsed.alerts], actor)
    if parsed.tool_version:  # the report itself says which version produced it
        conn.execute(
            "INSERT INTO tool_versions (tool, version, source) VALUES (%s,%s,'report') "
            "ON CONFLICT (tool) DO UPDATE SET version=EXCLUDED.version, source='report', reported_at=now()", (parsed.scanner, parsed.tool_version))
    db.audit(conn, actor, "ingest", "report", f"{parsed.scanner}:{parsed.target}",
             {"inserted": inserted, "updated": updated, "resolved": resolved, "alerts": len(alert_ids),
              **({"repo_waivers": parsed.meta.get("mitigated")} if parsed.scanner == "owasp-cve-lite" else {})})
    return {"scanner": parsed.scanner, "target": parsed.target, "inserted": inserted, "updated": updated, "resolved": resolved, "alerts": len(alert_ids), "meta": parsed.meta}


RADAR_MISSED_LIMIT = 2


def _radar_housekeeping(conn: Conn, parsed: ParsedReport, fps: list[str], actor: str) -> None:
    """Close alerts Radar stopped reporting: two consecutive whole-cluster reports without one resolves it, quietly.

    A report with no findings at all is indistinguishable from a failed read, so it resolves nothing.
    """
    # Only the cluster-wide report is complete; a namespace-scoped or custom-target report sees a subset and must not close the rest.
    if not parsed.findings or parsed.target != "k8s:cluster":
        return
    # Alerts carry no cluster, so housekeeping is only safe for the configured cluster's report: another cluster's report would
    # otherwise count every alert of this one as missed.
    if parsed.cluster and parsed.cluster != get_settings().cluster_name:
        return
    conn.execute(
        "UPDATE alerts SET missed = missed + 1 WHERE source='radar' AND status IN ('open','acknowledged','suppressed') AND NOT (fingerprint = ANY(%s))",
        (fps,),
    )
    for r in conn.execute(
        "UPDATE alerts SET status='resolved', updated_at=now() WHERE source='radar' AND status IN ('open','acknowledged','suppressed') "
        "AND missed >= %s RETURNING id",
        (RADAR_MISSED_LIMIT,),
    ).fetchall():
        db.audit(conn, actor, "alert.status", "alert", r["id"], {"status": "resolved", "reason": "absent from 2 consecutive Radar reports"})


def list_findings(conn: Conn, scanner: str | None = None, severity: str | None = None, status: str | None = "open",
                  target: str | None = None, q: str | None = None, limit: int = 50, offset: int = 0,
                  cluster: str | None = None, fixable: bool | None = None, kind: str | None = None,
                  deferred: bool | None = None) -> dict[str, Any]:
    where, args = ["TRUE"], {}
    if fixable is False and status == "open":  # most unfixed findings are auto-accepted; "non-patchable" must still list them
        where.append("(status = 'open' OR (status = 'accepted' AND data ? 'auto_accepted'))")
        status = None
    for col, val in (("scanner", scanner), ("severity", severity), ("status", status), ("target", target), ("kind", kind)):
        if val:
            where.append(f"{col} = %({col})s"); args[col] = val
    if cluster:  # rows stored before clusters existed carry none and belong to the configured cluster
        where.append("coalesce(cluster, %(default_cluster)s) = %(cluster)s"); args.update(cluster=cluster, default_cluster=get_settings().cluster_name)
    if fixable is True:  # a fix this project can apply now: deferred findings wait on an upstream release (see deferral.py)
        where.append(f"coalesce(fixed_version, '') <> '' AND NOT {deferral.ACTIVE_SQL}")
    elif fixable is False:
        where.append("kind = 'vulnerability' AND coalesce(fixed_version, '') = ''")
    if deferred is True:
        where.append(deferral.ACTIVE_SQL)
    elif deferred is False:
        where.append(f"NOT {deferral.ACTIVE_SQL}")
    if q:
        where.append("(vuln_id ILIKE %(q)s ESCAPE '\\' OR component ILIKE %(q)s ESCAPE '\\' OR title ILIKE %(q)s ESCAPE '\\' OR target ILIKE %(q)s ESCAPE '\\')"); args["q"] = like(q)
    sql = " AND ".join(where)
    total = conn.execute(f"SELECT count(*) AS n FROM findings WHERE {sql}", args).fetchone()["n"]  # type: ignore[index]
    rows = conn.execute(
        f"SELECT * FROM findings WHERE {sql} ORDER BY array_position(ARRAY['critical','high','medium','low','info'], severity), last_seen DESC LIMIT %(limit)s OFFSET %(offset)s",
        {**args, "limit": min(limit, 500), "offset": offset},
    ).fetchall()
    attach_risk(conn, rows, cluster)
    return {"total": total, "items": rows}


# ------------------------------------------------------------------ risk (CISA BOD 26-04)
def _cluster_sql() -> str:
    return "coalesce(cluster, %(default_cluster)s) = %(cluster)s"


def exposure_for(conn: Conn) -> dict[tuple[str, str], str]:
    """Declared exposure keyed by (target, cluster); cluster '' means every cluster. Anything absent is internal: never guessed."""
    return {(r["target"], r["cluster"]): r["exposure"] for r in conn.execute("SELECT target, cluster, exposure FROM asset_exposure")}


def is_public(exp: dict[tuple[str, str], str], target: str, cluster: str) -> bool:
    """A declaration for the row's own cluster wins; the any-cluster entry is the fallback."""
    return (exp.get((target, cluster)) or exp.get((target, ""))) == "public"


def attach_risk(conn: Conn, rows: list[dict[str, Any]], cluster: str | None = None) -> None:
    """Add a Table 1 verdict to each vulnerability row, in place."""
    vulns = [r for r in rows if r.get("kind") == "vulnerability"]
    if not vulns:
        return
    ids = sorted({r["vuln_id"] for r in vulns if r.get("vuln_id")})
    enr = {r["vuln_id"]: r for r in conn.execute("SELECT * FROM vuln_enrichment WHERE vuln_id = ANY(%s)", (ids,))} if ids else {}
    exp = exposure_for(conn)
    default = cluster or get_settings().cluster_name
    for r in vulns:
        r["risk"] = risk.classify(is_public(exp, r["target"], r.get("cluster") or default), enr.get(r.get("vuln_id")), r.get("vuln_id"), r.get("first_seen"))


def upsert_enrichment(conn: Conn, items: list[dict[str, Any]], actor: str, may_downgrade: bool = False) -> dict[str, Any]:
    """Store KEV and Vulnrichment data and audit the batch. The ingest credential is shared with scanner jobs, so without
    `may_downgrade` a CVE already in the KEV stays in it, and the earliest KEV date is kept while the other values still update: the
    rule is in the upsert itself, so two concurrent batches cannot get around it. Changes that lower automatable or technical impact are stored and recorded old to new."""
    held: list[str] = []
    lowered: list[dict[str, Any]] = []
    for i in items:
        before = conn.execute("SELECT kev, kev_added, automatable, technical_impact FROM vuln_enrichment WHERE vuln_id = %s", (i["vuln_id"],)).fetchone()
        row = conn.execute(
            "INSERT INTO vuln_enrichment AS e (vuln_id, kev, kev_added, automatable, technical_impact, source, fetched_at, set_by) "
            "VALUES (%(vuln_id)s, %(kev)s, %(kev_added)s, %(automatable)s, %(technical_impact)s, %(source)s, now(), %(actor)s) "
            "ON CONFLICT (vuln_id) DO UPDATE SET kev = EXCLUDED.kev, "
            "kev_added = CASE WHEN e.kev AND EXCLUDED.kev THEN LEAST(e.kev_added, EXCLUDED.kev_added) ELSE EXCLUDED.kev_added END, "
            "automatable = EXCLUDED.automatable, technical_impact = EXCLUDED.technical_impact, source = EXCLUDED.source, fetched_at = now(), set_by = EXCLUDED.set_by "
            "WHERE %(may)s OR NOT e.kev OR EXCLUDED.kev "
            "RETURNING vuln_id", {**i, "actor": actor, "may": may_downgrade}).fetchone()
        if row is None:
            held.append(i["vuln_id"])
        elif before and ((before["automatable"] == "yes" and i["automatable"] != "yes") or (before["technical_impact"] == "total" and i["technical_impact"] != "total")):
            lowered.append({"cve": i["vuln_id"], "automatable": [before["automatable"], i["automatable"]], "technical_impact": [before["technical_impact"], i["technical_impact"]]})
    db.audit(conn, actor, "security.enrichment", "vuln_enrichment", "batch", {
        "stored": len(items) - len(held), "kev": sum(1 for i in items if i["kev"]), "held_count": len(held), "lowered_count": len(lowered),
        "held_kev_downgrades": held[:50], "lowered": lowered[:50]})
    return {"stored": len(items) - len(held), "held": held}


def pending_cves(conn: Conn, max_age_hours: int = 24) -> list[str]:
    """Open CVE ids whose KEV and Vulnrichment data was never fetched or is older than max_age_hours."""
    return [r["vuln_id"] for r in conn.execute(
        "SELECT DISTINCT f.vuln_id FROM findings f LEFT JOIN vuln_enrichment e USING (vuln_id) "
        "WHERE f.kind = 'vulnerability' AND f.status = 'open' AND f.vuln_id ILIKE 'CVE-%%' "
        "AND (e.vuln_id IS NULL OR e.fetched_at < now() - make_interval(hours => %s)) ORDER BY 1", (max_age_hours,))]


def history_cves(conn: Conn) -> list[str]:
    """CVE ids that were open once and are resolved now, with no enrichment row. The job only needs to know which of them are in the KEV."""
    return [r["vuln_id"] for r in conn.execute(
        "SELECT DISTINCT f.vuln_id FROM findings f LEFT JOIN vuln_enrichment e USING (vuln_id) "
        "WHERE f.kind = 'vulnerability' AND f.status = 'resolved' AND f.vuln_id ILIKE 'CVE-%%' AND e.vuln_id IS NULL "
        "AND NOT EXISTS (SELECT 1 FROM findings o WHERE o.vuln_id = f.vuln_id AND o.kind = 'vulnerability' AND o.status = 'open') ORDER BY 1")]


def set_exposure(conn: Conn, target: str, cluster: str, exposure: str, reason: str, actor: str) -> dict[str, Any]:
    prev_row = conn.execute("SELECT exposure FROM asset_exposure WHERE target = %s AND cluster = %s", (target, cluster)).fetchone()
    previous = prev_row["exposure"] if prev_row else "internal"
    if previous == "public" and exposure == "internal" and not reason:
        raise Conflict("a reason is required to take a target off public")
    db.audit(conn, actor, "security.exposure", "image", target[:200], {"cluster": cluster, "exposure": exposure, "previous": previous, "reason": reason[:500]})
    if exposure == "internal":
        conn.execute("DELETE FROM asset_exposure WHERE target = %s AND cluster = %s", (target, cluster))
    else:
        conn.execute(
            "INSERT INTO asset_exposure (target, cluster, exposure, reason, set_by) VALUES (%s, %s, %s, %s, %s) "
            "ON CONFLICT (target, cluster) DO UPDATE SET exposure = EXCLUDED.exposure, reason = EXCLUDED.reason, set_by = EXCLUDED.set_by, set_at = now()",
            (target, cluster, exposure, reason, actor))
    return {"target": target, "cluster": cluster, "exposure": exposure}


def _exposure_rows(conn: Conn, rows: list[dict[str, Any]], cluster: str) -> list[dict[str, Any]]:
    """One row per image with open vulnerabilities, plus declared images with none, with what was declared and by whom."""
    decl = {(r["target"], r["cluster"]): r for r in conn.execute("SELECT target, cluster, exposure, reason, set_by, set_at FROM asset_exposure")}
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["target"]] = counts.get(r["target"], 0) + 1
    for (t, c) in decl:
        if c in ("", cluster):
            counts.setdefault(t, 0)
    out = []
    for t, n in counts.items():
        d = decl.get((t, cluster)) or decl.get((t, ""))
        out.append({"target": t, "findings": n, "exposure": d["exposure"] if d else "internal", "scope": None if not d else ("all" if d["cluster"] == "" else "cluster"),
                    "reason": d["reason"] if d else "", "set_by": d["set_by"] if d else None, "set_at": d["set_at"] if d else None})
    out.sort(key=lambda r: (r["exposure"] != "public", -r["findings"], r["target"]))
    return out[:300]


def security_overview(conn: Conn, cluster: str | None = None) -> dict[str, Any]:
    """Open vulnerabilities grouped by BOD 26-04 remediation timeline, most urgent first. Counts per timeline, not per severity."""
    args = {"cluster": cluster or get_settings().cluster_name, "default_cluster": get_settings().cluster_name}
    rows = conn.execute(
        f"SELECT id, vuln_id, target, component, version, severity, fixed_version, first_seen, kind, coalesce(cluster, %(default_cluster)s) AS cluster FROM findings "
        f"WHERE status = 'open' AND kind = 'vulnerability' AND scanner = 'trivy' AND {_cluster_sql()}", args).fetchall()
    attach_risk(conn, rows, args["cluster"])
    bands: dict[str, dict[str, Any]] = {b: {"findings": 0, "cves": set(), "overdue": 0, "fixable": 0} for b in risk.BANDS}
    for r in rows:
        b = bands[r["risk"]["band"]]
        b["findings"] += 1; b["cves"].add(r["vuln_id"]); b["overdue"] += int(r["risk"]["overdue"]); b["fixable"] += int(bool(r.get("fixed_version")))
    urgent = sorted((r for r in rows if r["risk"]["band"] not in (risk.UPGRADE, "unassessed")),
                    key=lambda r: (r["risk"]["due"] or "9999", risk.BANDS.index(r["risk"]["band"])))[:25]
    fresh = conn.execute("SELECT max(fetched_at) AS at, count(*) AS n, count(*) FILTER (WHERE kev) AS kev FROM vuln_enrichment").fetchone()
    return {"cluster": args["cluster"], "total": len(rows), "images": _exposure_rows(conn, rows, args["cluster"]),
            "bands": [{"band": k, "findings": v["findings"], "cves": len(v["cves"]), "overdue": v["overdue"], "fixable": v["fixable"]} for k, v in bands.items()],
            "urgent": [{k: r[k] for k in ("id", "vuln_id", "target", "component", "version", "fixed_version", "risk")} for r in urgent],
            "public_targets": sorted({t for (t, c), e in exposure_for(conn).items() if e == "public" and c in ("", args["cluster"])}),
            "enrichment": {"last_fetched": fresh["at"], "cves_known": fresh["n"], "in_kev": fresh["kev"]}}


def trivy_by_cluster(conn: Conn, only: str | None = None, running: set[str] | None = None) -> dict[str, Any]:
    """Trivy vulnerabilities per cluster and severity. A vulnerability is one (id, target, component, version).

    With `running`, the configured cluster counts only images that run now, so a replaced image drops out, and
    `totals.unscanned` says how many running images have no Trivy findings on record (unknown, not zero).
    Other clusters cannot be asked what they run, so they are counted as they are."""
    default = get_settings().cluster_name
    live, args = "", ()
    if running:
        live, args = "AND (coalesce(cluster, %s) <> %s OR target = ANY(%s))", (default, default, sorted(running))
    rows = conn.execute(
        f"""
        SELECT coalesce(cluster, %s) AS cluster, severity, status,
               count(DISTINCT concat_ws('|', vuln_id, target, component, version)) AS n,
               count(DISTINCT concat_ws('|', vuln_id, target, component, version)) FILTER (WHERE coalesce(fixed_version, '') <> '' AND NOT {deferral.ACTIVE_SQL}) AS fixable,
               count(DISTINCT concat_ws('|', vuln_id, target, component, version)) FILTER (WHERE {deferral.ACTIVE_SQL}) AS deferred
        FROM findings WHERE scanner='trivy' AND kind='vulnerability' AND status IN ('open','accepted') {live}
        GROUP BY 1, 2, 3
        """, (default, *args)).fetchall()
    sevs = ("critical", "high", "medium", "low")
    clusters: dict[str, dict[str, Any]] = {}
    for r in rows:
        c = clusters.setdefault(r["cluster"], {"cluster": r["cluster"], **{s: 0 for s in sevs}, "info": 0, "fixable": 0, "deferred": 0, "accepted": 0, "total": 0})
        if r["status"] == "accepted":
            c["accepted"] += r["n"]
            continue
        c[r["severity"]] += r["n"]
        c["fixable"] += r["fixable"] if r["severity"] in ("critical", "high") else 0  # "fixable" counts the ones to act on first
        c["deferred"] += r["deferred"] if r["severity"] in ("critical", "high") else 0  # fixed upstream or in application code: re-checked after 30 days
        c["total"] += r["n"]
    # The counts above are findings: one per (CVE, image, package). The same CVE in 30 images is 30 findings but one CVE to look up,
    # so critical and high are also counted as distinct CVEs and as images they affect, per cluster and over everything shown.
    distinct = conn.execute(
        f"""
        SELECT coalesce(cluster, %s) AS cluster, count(DISTINCT vuln_id) AS cves,
               count(DISTINCT vuln_id) FILTER (WHERE coalesce(fixed_version, '') <> '' AND NOT {deferral.ACTIVE_SQL}) AS fixable_cves,
               count(DISTINCT vuln_id) FILTER (WHERE {deferral.ACTIVE_SQL}) AS deferred_cves, count(DISTINCT target) AS images
        FROM findings WHERE scanner='trivy' AND kind='vulnerability' AND status='open' AND severity IN ('critical','high') {live}
        GROUP BY ROLLUP (1)
        """, (default, *args)).fetchall()
    scans = {r["cluster"]: r["t"] for r in conn.execute(
        "SELECT coalesce(cluster, %s) AS cluster, max(last_seen) AS t FROM findings WHERE scanner='trivy' GROUP BY 1", (default,))}
    zero = {"cves": 0, "fixable_cves": 0, "deferred_cves": 0, "images": 0}
    by_cluster = {r["cluster"]: r for r in distinct if r["cluster"] is not None}
    for c in clusters.values():
        d = by_cluster.get(c["cluster"], zero)
        c.update(cves=d["cves"], fixable_cves=d["fixable_cves"], deferred_cves=d["deferred_cves"], images=d["images"], last_scan=scans.get(c["cluster"]))
    if only is not None:
        clusters = {k: v for k, v in clusters.items() if k == only}
    ordered = sorted(clusters.values(), key=lambda c: (-c["critical"], -c["high"], c["cluster"]))
    totals = {s: sum(c[s] for c in ordered) for s in (*sevs, "info", "fixable", "deferred", "accepted", "total")}
    # A CVE open in two clusters is one CVE, so the totals cannot be the sum of the clusters' numbers.
    if only is None:
        whole = next((r for r in distinct if r["cluster"] is None), zero)
    else:
        whole = by_cluster.get(only, zero)
    totals.update(cves=whole["cves"], fixable_cves=whole["fixable_cves"], deferred_cves=whole["deferred_cves"], images=whole["images"])
    last = conn.execute("SELECT max(last_seen) AS t FROM findings WHERE scanner='trivy'").fetchone()["t"]  # type: ignore[index]
    if running:
        scanned = {r["target"] for r in conn.execute(
            "SELECT DISTINCT target FROM findings WHERE scanner='trivy' AND coalesce(cluster, %s) = %s", (default, default))}
        totals["unscanned"] = len(running - scanned)
    return {"clusters": ordered, "totals": totals, "last_scan": last}


def vulnerability_trend(conn: Conn, days: int = 30, cluster: str | None = None) -> dict[str, Any]:
    """Open Trivy vulnerabilities per day and severity for one cluster, rebuilt from when each was first seen and when it resolved.
    A vulnerability counts from the day it was first seen until the day a scan stopped reporting it. A risk acceptance does not remove it
    from the past, so the chart shows what was detected; the Overview shows what is still open."""
    days = max(1, min(int(days), 365))
    default = get_settings().cluster_name
    cl = cluster or default
    rows = conn.execute(
        """
        WITH d AS (SELECT generate_series(current_date - (%(n)s - 1), current_date, interval '1 day')::date AS day),
             f AS (SELECT severity, concat_ws('|', vuln_id, target, component, version) AS k, first_seen::date AS fs, resolved_at::date AS rs
                   FROM findings WHERE scanner='trivy' AND kind='vulnerability' AND coalesce(cluster, %(def)s) = %(cl)s)
        SELECT d.day, f.severity, count(DISTINCT f.k) AS n FROM d LEFT JOIN f ON f.fs <= d.day AND (f.rs IS NULL OR f.rs > d.day)
        GROUP BY 1, 2 ORDER BY 1
        """, {"n": days, "def": default, "cl": cl}).fetchall()
    series: dict[str, dict[str, Any]] = {}
    for r in rows:
        day = series.setdefault(r["day"].isoformat(), {"date": r["day"].isoformat(), "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        if r["severity"]:
            day[r["severity"]] = r["n"]
    points = list(series.values())
    for p in points:
        p["total"] = p["critical"] + p["high"] + p["medium"] + p["low"]
    first, last = (points[0], points[-1]) if points else ({}, {})
    change = {k: (last.get(k, 0) - first.get(k, 0)) for k in ("critical", "high", "medium", "low", "total")}
    return {"cluster": cl, "days": days, "points": points, "current": {k: last.get(k, 0) for k in ("critical", "high", "medium", "low", "total")}, "change": change}


def security_trend(conn: Conn, days: int = 30, cluster: str | None = None) -> dict[str, Any]:
    """Per day, how many vulnerabilities were open in each BOD 26-04 band and how many were past due, for one cluster.
    Each day re-classifies what was open that day: a CVE counts as being in the KEV only from its KEV date, and the clock
    and the past-due test use that day. Exposure and Vulnrichment values are today's, because only the current state is kept."""
    days = max(1, min(int(days), 365))
    default = get_settings().cluster_name
    cl = cluster or default
    rows = conn.execute(
        "SELECT concat_ws('|', vuln_id, target, component, version) AS k, min(vuln_id) AS vuln_id, min(target) AS target, min(first_seen) AS fs, "
        "bool_or(status = 'open') AS still_open, bool_or(status = 'accepted') AS accepted, max(resolved_at) AS rs, min(coalesce(cluster, %(def)s)) AS cluster "
        "FROM findings WHERE scanner = 'trivy' AND kind = 'vulnerability' AND coalesce(cluster, %(def)s) = %(cl)s GROUP BY 1", {"def": default, "cl": cl}).fetchall()
    # Accepted risks are left out of every day, as on the Security page: no date is kept for when an acceptance began.
    rows = [r for r in rows if r["still_open"] or not r["accepted"]]
    ids = sorted({r["vuln_id"] for r in rows if r["vuln_id"]})
    enr = {r["vuln_id"]: r for r in conn.execute("SELECT * FROM vuln_enrichment WHERE vuln_id = ANY(%s)", (ids,))} if ids else {}
    exp = exposure_for(conn)
    today = datetime.now(timezone.utc).date()
    out = []
    for i in range(days):
        day = today - timedelta(days=days - 1 - i)
        noon = datetime(day.year, day.month, day.day, 12, tzinfo=timezone.utc)
        p = {"date": day.isoformat(), "soon": 0, "d60": 0, "upgrade": 0, "unassessed": 0, "overdue": 0}
        for r in rows:
            if r["fs"] is None or r["fs"].date() > day or (not r["still_open"] and r["rs"] is not None and r["rs"].date() <= day):
                continue
            e = enr.get(r["vuln_id"])
            if e is None and not r["still_open"]:
                e = {}  # resolved before anyone looked it up: the job checks such CVEs against the KEV, so no row means not in the KEV
            if e and e.get("kev") and e.get("kev_added") is not None and e["kev_added"] > day:
                e = {**e, "kev": False, "kev_added": None}  # not yet in the KEV that day
            v = risk.classify(is_public(exp, r["target"], r["cluster"]), e, r["vuln_id"], r["fs"], noon)
            b = v["band"]
            if b in ("3d_forensic", "3d", "14d"):
                p["soon"] += 1
            elif b == "60d":
                p["d60"] += 1
            elif b == risk.UPGRADE:
                p["upgrade"] += 1
            else:
                p["unassessed"] += 1
            p["overdue"] += int(v["overdue"])
        out.append(p)
    last, first = (out[-1], out[0]) if out else ({}, {})
    keys = ("soon", "d60", "upgrade", "unassessed", "overdue")
    return {"cluster": cl, "days": days, "points": out, "current": {k: last.get(k, 0) for k in keys}, "change": {k: last.get(k, 0) - first.get(k, 0) for k in keys}}


def split_image(ref: str) -> dict[str, str | None]:
    """repository and tag of an image reference; a reference pinned only by digest shows the short digest as its tag."""
    name, _, digest = ref.partition("@")
    head, _, last = name.rpartition("/")
    last, _, tag = last.partition(":")
    repository = f"{head}/{last}" if head else last
    return {"repository": repository, "tag": tag or (digest[:19] if digest else None)}


def inventory(conn: Conn, running: list[dict[str, str]] | None = None) -> dict[str, Any]:
    """Container images known from scan results: where they run, what is open on them, and whether a signature and an SBOM exist.
    An image no scan has reported on is not listed, and a clean image appears only once a scan of it has been ingested."""
    default = get_settings().cluster_name
    rows = conn.execute(
        f"""
        SELECT target, coalesce(cluster, %s) AS cluster,
               count(DISTINCT k) FILTER (WHERE status='open' AND severity='critical') AS critical,
               count(DISTINCT k) FILTER (WHERE status='open' AND severity='high') AS high,
               count(DISTINCT k) FILTER (WHERE status='open' AND severity='medium') AS medium,
               count(DISTINCT k) FILTER (WHERE status='open' AND severity='low') AS low,
               count(DISTINCT k) FILTER (WHERE status='open' AND severity IN ('critical','high') AND fixed AND NOT deferred) AS fixable,
               count(DISTINCT k) FILTER (WHERE status='open' AND severity IN ('critical','high') AND deferred) AS deferred,
               count(DISTINCT k) FILTER (WHERE status='accepted') AS accepted,
               count(DISTINCT component) FILTER (WHERE status='open') AS packages, max(last_seen) AS last_scan
        FROM (SELECT *, concat_ws('|', vuln_id, target, component, version) AS k, coalesce(fixed_version,'') <> '' AS fixed, {deferral.ACTIVE_SQL} AS deferred
              FROM findings WHERE scanner='trivy' AND kind='vulnerability' AND status IN ('open','accepted')
                    AND target !~* '^(cis|source|k8s|repo|fs|config|sbom):') t  -- images only: a benchmark or source scan is not an image
        GROUP BY 1, 2 ORDER BY 3 DESC, 4 DESC, 1
        """, (default,)).fetchall()
    signed = {r["target"]: r["ok"] for r in conn.execute("SELECT target, bool_or(coalesce((data->>'verified')::boolean, false)) AS ok FROM findings WHERE scanner='cosign' GROUP BY 1").fetchall()}
    sboms = {r["target"] for r in conn.execute("SELECT DISTINCT target FROM findings WHERE scanner='cyclonedx'").fetchall()}
    systems = {r["target"]: r["os"] for r in conn.execute(
        "SELECT DISTINCT ON (target) target, data->>'os' AS os FROM findings WHERE scanner='trivy' AND data ? 'os' ORDER BY target, last_seen DESC").fetchall()}
    # Where each image runs now. Only the configured cluster can be asked, so other clusters' rows carry no placement.
    places: dict[str, list[dict[str, str]]] = {}
    for w in running or []:
        places.setdefault(w["image"], []).append(w)
    rows = [dict(r) for r in rows]
    seen = {r["target"] for r in rows if r["cluster"] == default}
    # A running image with no scan findings is listed with empty counts: unknown, not zero.
    empty = dict.fromkeys(("critical", "high", "medium", "low", "fixable", "deferred", "accepted", "packages", "last_scan"))
    rows += [{"target": image, "cluster": default, **empty} for image in sorted(places) if image not in seen]
    items = []
    for r in rows:
        here = places.get(r["target"], []) if r["cluster"] == default else []
        items.append({**r, "signed": signed.get(r["target"]), "sbom": r["target"] in sboms, **split_image(r["target"]),
                      "os": systems.get(r["target"]), "note": note_for(r["target"]),
                      **{plural: sorted({w[key] for w in here}) for plural, key in
                         (("namespaces", "namespace"), ("resources", "resource"), ("components", "component"))}})
    return {"items": items, "totals": {"images": len(items), "clusters": len({i["cluster"] for i in items}),
                                       "signed": sum(1 for i in items if i["signed"]), "with_sbom": sum(1 for i in items if i["sbom"])}}


def findings_summary(conn: Conn, running: set[str] | None = None) -> dict[str, Any]:
    # One vulnerability reported by two scanners is one vulnerability: count distinct (id, target, component, version).
    by_sev = {r["severity"]: r["n"] for r in conn.execute(
        "SELECT severity, count(DISTINCT concat_ws('|', coalesce(vuln_id, title), target, component, version)) AS n FROM findings "
        "WHERE status='open' AND kind IN ('vulnerability','misconfiguration','analysis') GROUP BY 1")}
    by_scanner = {r["scanner"]: r["n"] for r in conn.execute("SELECT scanner, count(*) AS n FROM findings WHERE status='open' GROUP BY 1")}
    sig = conn.execute(
        "SELECT count(*) FILTER (WHERE (data->>'verified')::boolean) AS verified, count(*) AS total FROM findings WHERE scanner='cosign' AND status='open'"
    ).fetchone()
    fixable = conn.execute(
        "SELECT count(DISTINCT concat_ws('|', vuln_id, target, component, version)) AS n FROM findings "
        f"WHERE status='open' AND kind='vulnerability' AND coalesce(fixed_version, '') <> '' AND NOT {deferral.ACTIVE_SQL}").fetchone()["n"]  # type: ignore[index]
    return {"open_by_severity": {s: by_sev.get(s, 0) for s in SEVERITY_ORDER}, "open_by_scanner": by_scanner,
            "signatures": {"verified": sig["verified"], "total": sig["total"]}, "fixable": fixable, "trivy": trivy_by_cluster(conn, running=running)}


# ------------------------------------------------------------------ approvals
def _expire(conn: Conn) -> None:
    conn.execute("UPDATE approvals SET status='expired' WHERE status='pending' AND expires_at <= now()")


def create_approval(conn: Conn, p: ProposalIn, created_by: str, settings: Settings, kube: Kube | None,
                    source: str = "agent", created_by_user: str | None = None) -> dict[str, Any]:
    """Record a proposal. Nothing touches the cluster. Diff and blast radius are computed here.

    created_by_user is the person behind a human-made proposal (None when the agent made it); it is what
    separation of duties compares, so signing in another way does not let the same person approve it."""
    try:
        diff, blast = actions.describe(p.action, kube)
    except actions.ActionRejected as e:
        raise Conflict(str(e)) from e
    if p.alert_id is not None and not conn.execute("SELECT 1 FROM alerts WHERE id=%s", (p.alert_id,)).fetchone():
        raise NotFound(f"alert {p.alert_id}")
    level = 3 if (settings.autonomy == "L3" and settings.l3_execute) else 2
    row = conn.execute(
        "INSERT INTO approvals (alert_id, level, action, diff, blast_radius, rationale, evidence, created_by, created_by_user, expires_at, source) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *",
        (p.alert_id, level, Jsonb(p.action.model_dump()), diff, blast, p.rationale, Jsonb(p.evidence), created_by, created_by_user,
         datetime.now(timezone.utc) + timedelta(hours=settings.approval_ttl_hours), source),
    ).fetchone()
    assert row is not None
    db.audit(conn, created_by, "approval.create", "approval", row["id"], {"action": p.action.model_dump(), "level": level})
    return row


def list_approvals(conn: Conn, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    _expire(conn)
    if status:
        return conn.execute("SELECT * FROM approvals WHERE status=%s ORDER BY created_at DESC LIMIT %s", (status, min(limit, 500))).fetchall()
    return conn.execute("SELECT * FROM approvals ORDER BY created_at DESC LIMIT %s", (min(limit, 500),)).fetchall()


def get_approval(conn: Conn, approval_id: int) -> dict[str, Any]:
    _expire(conn)
    row = conn.execute("SELECT * FROM approvals WHERE id=%s", (approval_id,)).fetchone()
    if not row:
        raise NotFound(f"approval {approval_id}")
    return row


def decide(conn: Conn, approval_id: int, approve: bool, who: Identity, reason: str, settings: Settings, kube: Kube | None) -> dict[str, Any]:
    """Approve or reject. Only a pending, unexpired proposal can be decided, once, by someone other than its creator.

    The checks live here, not only in the route, so every caller (API, MCP, CLI) gets them."""
    if not who.may_approve():
        raise Forbidden("this credential may not approve or reject proposals")
    actor = who.actor
    _expire(conn)
    current = conn.execute("SELECT * FROM approvals WHERE id=%s FOR UPDATE", (approval_id,)).fetchone()
    if not current:
        raise NotFound(f"approval {approval_id}")
    if current["status"] != "pending":
        raise Conflict(f"approval {approval_id} is already {current['status']}")
    if current["created_by"] == actor or (current["created_by_user"] and current["created_by_user"] == who.user):
        raise Forbidden("the creator of a proposal cannot decide it")
    if approve and len(reason.strip()) < 3:
        raise Conflict("approving needs a reason")
    new_status = "approved" if approve else "rejected"
    row = conn.execute(
        "UPDATE approvals SET status=%s, decided_by=%s, decided_at=now(), decision_reason=%s WHERE id=%s RETURNING *",
        (new_status, actor, reason.strip()[:1000], approval_id),
    ).fetchone()
    assert row is not None
    db.audit(conn, actor, "approval.approve" if approve else "approval.reject", "approval", approval_id, {"reason": reason.strip()[:200]})
    if approve and current["level"] == 3:
        if settings.autonomy != "L3" or not settings.l3_execute or kube is None:
            row = conn.execute(
                "UPDATE approvals SET status='failed', executed_at=now(), execution_result=%s WHERE id=%s RETURNING *",
                (Jsonb({"error": "execution is disabled (autonomy or KUBESEARCH_L3_EXECUTE)"}), approval_id),
            ).fetchone()
            db.audit(conn, "system", "approval.execute_blocked", "approval", approval_id, {})
        else:
            action = _ACTION.validate_python(current["action"])  # re-validated: the allowlist applies at execution too
            try:
                result, status = actions.execute(action, kube), "executed"
            except Exception as e:  # noqa: BLE001 - recorded, not swallowed
                result, status = {"error": f"{type(e).__name__}: {str(e)[:300]}"}, "failed"
            row = conn.execute("UPDATE approvals SET status=%s, executed_at=now(), execution_result=%s WHERE id=%s RETURNING *", (status, Jsonb(result), approval_id)).fetchone()
            db.audit(conn, "system", f"approval.{status}", "approval", approval_id, {"result": result})
    assert row is not None
    return row


# ------------------------------------------------------------------ overview, audit
BUCKETS = 12
# Seeded demo rows are recognisable so the console can say so: alerts by fingerprint, the rest by source.
DEMO_SQL = ("SELECT (SELECT count(*) FROM alerts WHERE fingerprint LIKE 'seed-demo:%%') + "
            "(SELECT count(*) FROM findings WHERE source='seed-demo') AS n")


def overview(conn: Conn, hours: int = 6, running: set[str] | None = None) -> dict[str, Any]:
    """Everything the Overview screen shows. `hours` is the window; the timeline always has 12 buckets."""
    hours = min(max(hours, 1), 24 * 30)
    _expire(conn)
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=hours)
    bucket_s = hours * 3600 / BUCKETS

    sev = {r["severity"]: r["n"] for r in conn.execute("SELECT severity, count(*) AS n FROM alerts WHERE status IN ('open','acknowledged') GROUP BY 1")}
    pending = conn.execute("SELECT count(*) AS n, min(created_at) AS oldest FROM approvals WHERE status='pending'").fetchone()
    demo = conn.execute(DEMO_SQL).fetchone()["n"]  # type: ignore[index]

    series = {s: [0] * BUCKETS for s in SEVERITY_ORDER}
    for r in conn.execute(
        "SELECT severity, least(%s - 1, floor(extract(epoch FROM (first_seen - %s)) / %s)::int) AS b, count(*) AS n FROM alerts WHERE first_seen >= %s GROUP BY 1, 2",
        (BUCKETS, start, bucket_s, start),
    ):
        series[r["severity"]][max(r["b"], 0)] += r["n"]
    buckets = [(start + timedelta(seconds=bucket_s * i)).isoformat() for i in range(BUCKETS)]

    namespaces = conn.execute(
        """
        SELECT coalesce(namespace, '(cluster)') AS name,
               count(*) FILTER (WHERE status IN ('open','acknowledged')) AS alerts_open,
               count(*) FILTER (WHERE last_seen >= %s) AS alerts_in_window
        FROM alerts GROUP BY 1 HAVING count(*) FILTER (WHERE status IN ('open','acknowledged') OR last_seen >= %s) > 0
        ORDER BY alerts_open DESC, alerts_in_window DESC, name LIMIT 8
        """,
        (start, start),
    ).fetchall()

    sig = conn.execute("SELECT count(*) FILTER (WHERE (data->>'verified')::boolean) AS verified, count(*) AS total FROM findings WHERE scanner='cosign' AND status='open'").fetchone()
    sbom = conn.execute("SELECT coalesce(sum((data->>'components')::int), 0) AS n FROM findings WHERE kind='sbom' AND status='open'").fetchone()["n"]  # type: ignore[index]
    last_scan = conn.execute("SELECT max(last_seen) AS t FROM findings WHERE kind <> 'drift'").fetchone()["t"]  # type: ignore[index]

    latest = conn.execute("SELECT id, alert_id, window_start, window_end, summary, structured, model, created_at FROM incident_summaries ORDER BY id DESC LIMIT 1").fetchone()
    briefing = None
    if latest:
        st = latest["structured"] or {}
        sentences = [{"text": st.get("headline") or latest["summary"], "alert_id": latest["alert_id"], "key": (st.get("findings") or [{}])[0].get("evidence", [""])[0] if st.get("findings") else ""}]
        for f in (st.get("findings") or [])[:5]:
            ev = (f.get("evidence") or [""])[0]
            if f.get("statement", "").strip() == sentences[0]["text"].strip():
                continue  # a model that repeats its headline as the only finding must not show it twice
            sentences.append({"text": f.get("statement", ""), "alert_id": latest["alert_id"], "key": ev})
        briefing = {"generated_at": latest["created_at"], "model": latest["model"], "window_start": latest["window_start"], "window_end": latest["window_end"],
                    "severity": st.get("severity"), "sentences": [x for x in sentences if x["text"]]}

    # The CKS Summary: the model's log summary first (the live incident), cleaned up, then plain-language counts of critical and
    # high vulnerabilities and what Radar reports. The counts come from the database, never from the model.
    facts = briefing_lines.load_facts(conn)
    if briefing is not None or briefing_lines.has_data(facts):
        if briefing is None:
            briefing = {"generated_at": now, "model": "database counts", "window_start": start, "window_end": now, "severity": None, "sentences": []}
        logs = [dict(x, text=briefing_lines.plain(x["text"]), kind="logs") for x in briefing["sentences"]]
        briefing["sentences"] = briefing_lines.dedupe([x for x in logs if x["text"]]) + briefing_lines.compose(facts)

    return {
        "window": {"hours": hours, "start": start, "end": now},
        "alerts_open": {s: sev.get(s, 0) for s in SEVERITY_ORDER},
        "alerts_open_total": sum(sev.values()),
        "pending_approvals": pending["n"],
        "oldest_pending": pending["oldest"],
        "findings": findings_summary(conn, running),
        "supply": {"signed": sig["verified"], "signed_total": sig["total"], "sbom_components": int(sbom), "last_scan": last_scan},
        "timeline": {"buckets": buckets, "series": series},
        "namespaces": namespaces,
        "briefing": briefing,
        "demo_data": demo > 0,
    }


def list_audit(conn: Conn, limit: int = 100) -> list[dict[str, Any]]:
    return conn.execute("SELECT id, at, actor, action, subject_type, subject_id, detail, hash FROM audit_log ORDER BY id DESC LIMIT %s", (min(limit, 500),)).fetchall()


# ------------------------------------------------------------------ agent and MCP observability
def record_mcp_call(conn: Conn, tool: str, actor: str, arg_names: list[str], latency_ms: int, outcome: str, server: str = "kubesearch-mcp") -> None:
    conn.execute(
        "INSERT INTO mcp_calls (server, tool, actor, arg_names, latency_ms, outcome) VALUES (%s,%s,%s,%s,%s,%s)",
        (server, tool[:80], actor[:120], sorted(arg_names)[:20], max(0, int(latency_ms)), outcome),
    )


def agent_observability(conn: Conn, hours: int = 24) -> dict[str, Any]:
    """What the agents and MCP servers ran in the last `hours`: model calls, MCP tool calls, agent writes and the newest events."""
    hours = max(1, min(int(hours), 168))
    since = f"now() - make_interval(hours => {hours})"
    models = conn.execute(
        f"""SELECT kind, model, count(*) AS calls,
                   count(*) FILTER (WHERE outcome = 'ok') AS ok,
                   count(*) FILTER (WHERE outcome = 'invalid_output') AS invalid,
                   count(*) FILTER (WHERE outcome = 'timeout') AS timeouts,
                   count(*) FILTER (WHERE outcome = 'fallback') AS fallbacks,
                   count(*) FILTER (WHERE outcome NOT IN ('ok','invalid_output','timeout','fallback')) AS errors,
                   coalesce(percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms), 0)::int AS p50_ms,
                   coalesce(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms), 0)::int AS p95_ms,
                   coalesce(sum(redactions), 0)::int AS redactions, max(at) AS last_at
            FROM ai_calls WHERE at > {since} GROUP BY kind, model ORDER BY calls DESC"""
    ).fetchall()
    tools = conn.execute(
        f"""SELECT server, tool, count(*) AS calls,
                   count(*) FILTER (WHERE outcome = 'ok') AS ok,
                   count(*) FILTER (WHERE outcome = 'rejected') AS rejected,
                   count(*) FILTER (WHERE outcome = 'error') AS errors,
                   coalesce(percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms), 0)::int AS p50_ms,
                   count(DISTINCT actor) AS callers, max(at) AS last_at
            FROM mcp_calls WHERE at > {since} GROUP BY server, tool ORDER BY calls DESC"""
    ).fetchall()
    writes = conn.execute(
        f"""SELECT actor, action, count(*) AS n, max(at) AS last_at FROM audit_log
            WHERE at > {since} AND (actor LIKE 'agent%%' OR actor LIKE 'system%%' OR actor LIKE 'mcp%%' OR actor LIKE 'token:%%')
            GROUP BY actor, action ORDER BY n DESC LIMIT 30"""
    ).fetchall()
    heartbeats = conn.execute(
        "SELECT name, kind, version, node, pods, lines_total, errors_total, last_seen FROM agents "
        "WHERE last_seen > now() - interval '24 hours' ORDER BY last_seen DESC LIMIT 50"
    ).fetchall()
    stale_agents = conn.execute("SELECT count(*) AS n FROM agents WHERE last_seen <= now() - interval '24 hours'").fetchone()["n"]  # type: ignore[index]
    radar_sev = {r["severity"]: r["n"] for r in conn.execute(
        "SELECT severity, count(*) AS n FROM findings WHERE scanner = 'radar' AND status = 'open' GROUP BY 1")}
    radar_seen = conn.execute("SELECT max(last_seen) AS t FROM findings WHERE scanner = 'radar'").fetchone()["t"]  # type: ignore[index]
    recent = conn.execute(
        f"""(SELECT at, 'model' AS source, kind || ' via ' || model AS what, actor, outcome, latency_ms FROM ai_calls WHERE at > {since})
            UNION ALL
            (SELECT at, 'mcp', server || ' / ' || tool, actor, outcome, latency_ms FROM mcp_calls WHERE at > {since})
            UNION ALL
            (SELECT at, 'audit', action || ' ' || subject_type || ' ' || subject_id, actor, 'ok', NULL FROM audit_log
               WHERE at > {since} AND (actor LIKE 'agent%%' OR actor LIKE 'mcp%%'))
            ORDER BY at DESC LIMIT 40"""
    ).fetchall()
    total_model = sum(m["calls"] for m in models)
    total_mcp = sum(t["calls"] for t in tools)
    return {
        "hours": hours,
        "summary": {
            "model_calls": total_model,
            "model_ok": sum(m["ok"] for m in models),
            "mcp_calls": total_mcp,
            "mcp_ok": sum(t["ok"] for t in tools),
            "mcp_tools_used": len(tools),
            "agents_online": sum(1 for h in heartbeats if (datetime.now(timezone.utc) - h["last_seen"]).total_seconds() < 300),
            "agents_stale": stale_agents,
            "radar_open": sum(radar_sev.values()),
        },
        "radar": {"open_by_severity": {s: radar_sev.get(s, 0) for s in ("critical", "high", "medium", "low")}, "last_seen": radar_seen},
        "models": models, "tools": tools, "writes": writes, "agents": heartbeats, "recent": recent,
    }
