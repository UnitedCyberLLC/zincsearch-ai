"""The CKS Summary lines that come from the database, written in plain language.

The counts are read from the findings table, never from model text: a small model that is asked to "explain the count"
will invent one. The log summary the model writes is cleaned up and added after these lines.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from . import deferral

_DIGEST = re.compile(r"@sha256:[0-9a-f]{12,64}")
_STALE_HOURS = 6


def short_image(target: str) -> str:
    """localhost:32000/kubesearch-keep-ui@sha256:abc... -> kubesearch-keep-ui."""
    name = _DIGEST.sub("", target or "").rsplit("/", 1)[-1]
    return name.split(":", 1)[0] or (target or "an image")


def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def ago(then: datetime | None, now: datetime | None = None) -> str:
    if not then:
        return "at an unknown time"
    secs = max(0, int(((now or datetime.now(timezone.utc)) - then).total_seconds()))
    if secs < 90:
        return "just now"
    if secs < 5400:
        return f"{round(secs / 60)} minutes ago"
    if secs < 172800:
        return f"{round(secs / 3600)} hours ago"
    return f"{round(secs / 86400)} days ago"


def load_facts(conn: Any) -> dict[str, Any]:
    """Counts for the briefing. Critical and high vulnerabilities, and what Radar reports."""
    key = "concat_ws('|', vuln_id, target, component, version)"
    fixed = f"coalesce(fixed_version, '') <> '' AND NOT {deferral.ACTIVE_SQL}"
    vuln = conn.execute(
        f"""SELECT count(DISTINCT vuln_id) AS cves,
                   count(DISTINCT vuln_id) FILTER (WHERE severity = 'critical') AS critical,
                   count(DISTINCT vuln_id) FILTER (WHERE {fixed}) AS cves_with_fix,
                   count(DISTINCT {key}) FILTER (WHERE {fixed}) AS fixable,  -- same key as the Fixable tile on the Overview page
                   count(DISTINCT {key}) FILTER (WHERE {deferral.ACTIVE_SQL}) AS deferred,
                   count(DISTINCT target) AS images
            FROM findings WHERE status = 'open' AND kind = 'vulnerability' AND severity IN ('critical', 'high')"""
    ).fetchone()
    top = conn.execute(
        f"""SELECT target, count(DISTINCT {key}) AS n FROM findings
            WHERE status = 'open' AND kind = 'vulnerability' AND severity IN ('critical', 'high')
            GROUP BY target ORDER BY n DESC LIMIT 3"""
    ).fetchall()
    radar_sev = {r["severity"]: r["n"] for r in conn.execute(
        "SELECT severity, count(*) AS n FROM findings WHERE scanner = 'radar' AND status = 'open' GROUP BY 1")}
    radar_kinds = conn.execute(
        "SELECT coalesce(data->>'kind', 'Other') AS kind, count(*) AS n FROM findings "
        "WHERE scanner = 'radar' AND status = 'open' GROUP BY 1 ORDER BY n DESC LIMIT 3").fetchall()
    radar_top = conn.execute(
        "SELECT component, title FROM findings WHERE scanner = 'radar' AND status = 'open' AND severity IN ('critical', 'high') "
        "ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END, last_seen DESC LIMIT 2").fetchall()
    radar_seen = conn.execute("SELECT max(last_seen) AS t FROM findings WHERE scanner = 'radar'").fetchone()["t"]
    return {"vuln": dict(vuln or {}), "risk": risk_facts(conn), "top_images": [(short_image(r["target"]), r["n"]) for r in top],
            "radar": {"severity": radar_sev, "kinds": [(r["kind"], r["n"]) for r in radar_kinds], "last_seen": radar_seen,
                                            "top": [(r["component"], r["title"]) for r in radar_top]}}


def risk_facts(conn: Any) -> dict[str, Any]:
    """The open vulnerabilities as CISA BOD 26-04 remediation timelines: what is due soon, what is late, and the most urgent one."""
    from . import repo  # repo imports this module, so the import waits until it is needed
    o = repo.security_overview(conn)
    n = {b["band"]: b for b in o["bands"]}
    top = o["urgent"][0] if o["urgent"] else None
    return {
        "total": o["total"],
        "soon": sum(n[b]["findings"] for b in ("3d_forensic", "3d", "14d")),
        "forensic": n["3d_forensic"]["findings"],
        "overdue": sum(b["overdue"] for b in o["bands"]),
        "d60": n["60d"]["findings"], "upgrade": n["upgrade"]["findings"], "unassessed": n["unassessed"]["findings"],
        "public": len(o["public_targets"]),
        "top": None if not top else {"cve": top["vuln_id"], "component": top["component"], "image": short_image(top["target"]),
                                     "due": top["risk"]["due"], "overdue": top["risk"]["overdue"], "kev": top["risk"]["kev"],
                                     "automatable": top["risk"]["automatable"], "exposed": top["risk"]["exposed"]},
    }


def security_sentences(r: dict[str, Any]) -> list[str]:
    """Vulnerabilities by remediation deadline (CISA BOD 26-04), not by how many there are or how severe the label says."""
    total = int(r.get("total") or 0)
    if not total:
        return ["No vulnerabilities are open right now."]
    soon, late, forensic = int(r.get("soon") or 0), int(r.get("overdue") or 0), int(r.get("forensic") or 0)
    if soon:
        out = [f"{plural(soon, 'vulnerability', 'vulnerabilities')} must be fixed within 14 days under CISA BOD 26-04" +
               (f"; {late} {'is' if late == 1 else 'are'} already past due." if late else ".")]
    else:
        out = ["Nothing is due within 14 days under CISA BOD 26-04" + (f", but {late} {'is' if late == 1 else 'are'} past due." if late else ".")]
    if forensic:
        out.append(f"{plural(forensic, 'finding')} {'needs' if forensic == 1 else 'need'} forensic triage first, because {'it is' if forensic == 1 else 'they are'} public and actively exploited.")
    t = r.get("top")
    if t and t.get("cve"):
        why = ", ".join(x for x in ("in CISA's Known Exploited Vulnerabilities list" if t.get("kev") else "", "an attacker can automate it" if t.get("automatable") == "yes" else "",
                                    "the image is public" if t.get("exposed") else "") if x)
        due = f"due {t['due']}" + (" and late" if t.get("overdue") else "") if t.get("due") else ""
        out.append(f"Start with {t['cve']} in {t.get('component') or 'an unnamed package'} ({t['image']})" + (f": {why}" if why else "") + (f"; {due}." if due else "."))
    if not int(r.get("public") or 0):
        out.append("No image is declared public, so every deadline assumes internal exposure. Declare anything reachable from the internet on the Security page.")
    if int(r.get("unassessed") or 0):
        out.append(f"{plural(int(r['unassessed']), 'finding')} could not be assessed yet because its exploitation data has not been fetched.")
    out.append(f"{int(r.get('d60') or 0)} more are due within 60 days and {int(r.get('upgrade') or 0)} can wait for the next system upgrade. Severity labels and CVE counts do not set these dates.")
    return out


def radar_sentences(k: dict[str, Any], now: datetime | None = None) -> list[str]:
    sev, seen = k.get("severity") or {}, k.get("last_seen")
    if seen is None:
        return ["Radar has not reported on the cluster yet, so cluster health checks are missing from this summary."]
    current = now or datetime.now(timezone.utc)
    when = ago(seen, current)
    total = sum(int(n) for n in sev.values())
    stale = (current - seen).total_seconds() > _STALE_HOURS * 3600
    note = f" That check is {when}, which is older than usual, so it may be out of date." if stale else f" Its last check finished {when}."
    if not total:
        return [f"Radar, the cluster health checker, found no open problems.{note}"]
    parts = [f"{int(sev[s])} {s}" for s in ("critical", "high", "medium", "low") if sev.get(s)]
    line = f"Radar, the cluster health checker, has {plural(total, 'open problem')}: {', '.join(parts)}."
    top = [f"{comp}: {plain(tidy_detail(title)).rstrip('.')}" for comp, title in (k.get("top") or []) if comp and title]
    if top:
        line += f" The most serious {'is' if len(top) == 1 else 'are'}: {'; '.join(t[:160] for t in top)}."
    else:
        kinds = [f"{kind.lower()} ({n})" for kind, n in (k.get("kinds") or [])[:2]]
        if kinds:
            calm = "" if (sev.get("critical") or sev.get("high")) else "Nothing is high or critical. "
            line += f" {calm}Most are {' and '.join(kinds)} checks."
    return [line + note]


_ID = re.compile(r"\b[\w.-]+/[0-9a-f]{6,}\b")
_MD = re.compile(r"[`*_]{1,3}")


_DETAIL = re.compile(r",? ?(?:pods?: )?\[[^\]]*\]|,? expected \d+")


def tidy_detail(text: str) -> str:
    """Radar titles can carry pod lists such as ', pods: [Pod/x-1], expected 1'. The resource name already says where."""
    return re.sub(r"\s{2,}", " ", _DETAIL.sub("", text or "")).strip(" ,;")


def plain(text: str) -> str:
    """Make one model sentence read like speech: no markdown, no evidence ids, a capital letter on a plain first word, and a full stop.

    Redaction placeholders (‹NUM›, ‹›) mean the model quoted a log line instead of explaining it. Such a sentence says nothing to
    a reader, so it is dropped."""
    if "‹" in (text or "") or "›" in (text or ""):
        return ""
    t = _MD.sub("", _ID.sub("", text or "")).strip(" -:;\n\t")
    t = re.sub(r"\s{2,}", " ", t).replace(" ,", ",").replace(" .", ".")
    if not t:
        return ""
    first = t.split(" ", 1)[0]
    if first.isalpha() and first.islower():  # a name such as checkout-api or pod-7 is case-sensitive: leave it as written
        t = t[0].upper() + t[1:]
    return t if t[-1] in ".!?" else t + "."


def has_data(facts: dict[str, Any]) -> bool:
    """False for a console that has never seen a scan or a Radar report, so an empty briefing stays empty."""
    return bool(facts["risk"].get("total")) or facts["radar"].get("last_seen") is not None


def dedupe(sentences: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The model often repeats a sentence in other capitals ("Multiple errors..." twice). Keep the first of each."""
    seen: set[str] = set()
    out = []
    for x in sentences:
        key = re.sub(r"[^a-z0-9]+", " ", x["text"].lower()).strip()
        if key and key not in seen:
            seen.add(key)
            out.append(x)
    return out


def compose(facts: dict[str, Any], now: datetime | None = None) -> list[dict[str, Any]]:
    """The database-backed lines of the briefing: the security and Radar counts."""
    lines = [("security", s) for s in security_sentences(facts["risk"])]
    lines += [("radar", s) for s in radar_sentences(facts["radar"], now)]
    return [{"text": text, "alert_id": None, "key": "", "kind": kind} for kind, text in lines]
