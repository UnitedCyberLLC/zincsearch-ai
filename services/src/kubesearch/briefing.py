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
    return {"vuln": dict(vuln or {}), "top_images": [(short_image(r["target"]), r["n"]) for r in top],
            "radar": {"severity": radar_sev, "kinds": [(r["kind"], r["n"]) for r in radar_kinds], "last_seen": radar_seen,
                                            "top": [(r["component"], r["title"]) for r in radar_top]}}


def security_sentences(v: dict[str, Any], top_images: list[tuple[str, int]]) -> list[str]:
    cves = int(v.get("cves") or 0)
    if not cves:
        return ["No critical or high-severity vulnerabilities are open right now."]
    critical, with_fix = int(v.get("critical") or 0), int(v.get("cves_with_fix") or 0)
    images, fixable, deferred = int(v.get("images") or 0), int(v.get("fixable") or 0), int(v.get("deferred") or 0)
    if cves == 1:
        out = [f"1 critical or high-severity vulnerability (CVE) is open in {plural(images, 'image')}" +
               ("; it is critical." if critical else "; it is high severity.")]
    else:
        out = [f"{cves} critical or high-severity vulnerabilities (CVEs) are open across {plural(images, 'image')}; "
               f"{critical} of them {'is' if critical == 1 else 'are'} critical."]
    if with_fix:
        out.append(f"{with_fix} of those {'has' if with_fix == 1 else 'have'} a fix you can apply today. That is "
                   f"{plural(fixable, 'fix', 'fixes')} to roll out, because the same CVE in two images counts twice.")
    else:
        out.append("None of them has a fix you can apply today.")
    waiting = cves - with_fix
    if waiting > 0:
        out.append(f"The other {waiting} have no fix you can apply today.")
    if deferred:
        out.append(f"{plural(deferred, 'finding')} {'is' if deferred == 1 else 'are'} deferred because the fix depends on an upstream "
                   "release or on application code. They are re-checked later and are not counted as fixable.")
    if top_images and top_images[0][1] > 0:
        name, n = top_images[0]
        out.append(f"{name} has the most, with {n} critical or high findings, so start there.")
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
    return bool(facts["vuln"].get("cves")) or facts["radar"].get("last_seen") is not None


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
    lines = [("security", s) for s in security_sentences(facts["vuln"], facts["top_images"])]
    lines += [("radar", s) for s in radar_sentences(facts["radar"], now)]
    return [{"text": text, "alert_id": None, "key": "", "kind": kind} for kind, text in lines]
