"""Radar issues (`GET /api/issues` on the Radar service, read-only; nothing is sent to a model)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from ..models import AlertIn, FindingIn, ParsedReport
from .common import ReportError, as_dict, as_list, text

_HIGH = re.compile(r"back-?off|crashloop|oomkilled|imagepull|errimage|evicted|failed to pull|unschedulable|0/\d+ nodes", re.I)
_SEVERITY = {"critical": "critical", "error": "high", "warning": "medium", "info": "low"}


def _severity(radar_severity: str, reason: str, msg: str) -> str:
    """Radar's own rating, raised to high for the failures that take a workload down."""
    base = _SEVERITY.get(radar_severity.lower(), "low")
    if base in ("low", "medium") and _HIGH.search(f"{reason} {msg}"):
        return "high"
    return base


_ALNUM = "bcdfghjklmnpqrstvwxz2456789"  # the alphabet Kubernetes uses for generated name suffixes
_SUFFIX = f"[{_ALNUM}]{{5}}"
_RS_HASH = f"[{_ALNUM}]{{8,10}}"
_DEPLOY_POD = re.compile(rf"^(?P<w>.+)-(?P<rs>{_RS_HASH})-{_SUFFIX}$")
_RS_ONLY = re.compile(rf"^(?P<w>.+)-(?P<rs>{_RS_HASH})$")
_CRON_RUN = re.compile(rf"^(?P<w>.+)-\d{{8,11}}(?:-{_SUFFIX})?$")
_POD_SUFFIX = re.compile(rf"^(?P<w>.+)-{_SUFFIX}$")
_POD_IN_MSG = re.compile(rf"[a-z0-9][a-z0-9.-]*-{_RS_HASH}-{_SUFFIX}(?![a-z0-9])")
_GENERATED = {"Pod", "ReplicaSet", "Job", "ReplicationController"}
_HOLD_MSG = re.compile(r"not ready|no endpoints", re.IGNORECASE)


def _is_hash(s: str) -> bool:
    """A generated ReplicaSet hash has digits and letters; 'cache' or 'bcdfghjk' is a name, not a hash."""
    return any(c.isdigit() for c in s) and any(c.isalpha() for c in s)


def workload_of(kind: str, obj: str, parent: str | None = None) -> str:
    """The stable owner of a finding's object: pods, replica sets and job runs lose their generated suffixes.

    `parent` (an owner the caller already knows) is authoritative when set. StatefulSet names, and every kind that is not generated
    (Service, PVC, Node, Ingress...), are returned unchanged.
    """
    if parent:
        return parent
    if kind not in _GENERATED:
        return obj
    if m := _CRON_RUN.match(obj):
        return m["w"]
    if (m := _DEPLOY_POD.match(obj)) and _is_hash(m["rs"]):
        return m["w"]
    if kind == "ReplicaSet" and (m := _RS_ONLY.match(obj)) and _is_hash(m["rs"]):
        return m["w"]
    if kind in ("Pod", "Job") and (m := _POD_SUFFIX.match(obj)):
        return m["w"]
    return obj


def _normalize_message(msg: str, obj: str) -> str:
    out = msg.replace(obj, "<pod>") if obj else msg
    out = _POD_IN_MSG.sub(lambda m: "<pod>" if _is_hash(m[0].rsplit("-", 2)[1]) else m[0], out)
    return re.sub(r"\d+", "N", out)[:160]


def fingerprint(kind: str, ns: str, obj: str, parent: str | None, msg: str) -> str:
    kind_norm = "Workload" if kind in ("Pod", "ReplicaSet", "Job") else kind
    return "radar:v1:" + hashlib.sha256(
        f"{kind_norm}|{ns}|{workload_of(kind, obj, parent)}|{_normalize_message(msg, obj)}".encode()
    ).hexdigest()[:32]


def parse(report: Any, target: str | None = None) -> ParsedReport:
    d = as_dict(report, "radar")
    if "issues" not in d:
        raise ReportError("radar: not a Radar issues report (no issues list)")
    issues = d["issues"]
    if issues is None and d.get("total") == 0:  # a healthy cluster may answer null, but only together with an explicit total of 0
        issues = []
    if not isinstance(issues, list):
        raise ReportError("radar: the issues field is not a list")
    tgt = target or "k8s:cluster"
    findings: list[FindingIn] = []
    alerts: list[AlertIn] = []
    for r in issues:
        if not isinstance(r, dict):
            continue
        kind = text(r.get("kind"), 80) or "Unknown"
        ns = text(r.get("namespace"), 253) or ""
        obj = text(r.get("name"), 253) or "unknown"
        reason = text(r.get("reason"), 200) or ""
        msg = text(r.get("message"), 600) or reason or "problem detected"
        sev = _severity(text(r.get("severity"), 20) or "", reason, msg)
        name = f"{ns}/{obj}" if ns else obj
        title = f"{reason}: {msg}" if reason and reason not in msg else msg
        findings.append(
            FindingIn(
                scanner="radar", kind="analysis", target=tgt, component=f"{kind}/{name}", severity=sev, title=title[:600],
                data={"kind": kind, "name": name, "category": text(r.get("category"), 80), "group": text(r.get("category_group"), 80)},
            )
        )
        # Workload problems and anything high become alerts; configuration chatter stays a finding.
        if sev in ("high", "critical"):
            fp = fingerprint(kind, ns, obj, None, f"{r.get('category') or ''}|{reason}|{msg}")
            alerts.append(
                AlertIn(
                    fingerprint=fp, title=f"{kind} {name}: {(reason or msg)[:120]}", severity=sev, source="radar",
                    namespace=ns or None, workload=workload_of(kind, obj), summary=msg,
                )
            )
    total = d.get("total")
    matched = d.get("total_matched")
    # Radar lists sources it could not read (Helm, when its read-only access is denied) as {"source": ..., "reason": ...}.
    unchecked = []
    for u in as_list(d.get("unchecked_sources")):
        if isinstance(u, dict):
            unchecked.append(text(f"{u.get('source')}: {u.get('reason')}", 100))
        elif isinstance(u, (str, int)):
            unchecked.append(text(u, 100))
    # Fewer issues returned than Radar matched means the list was cut short, so it cannot say what has gone away.
    expected = max((n for n in (total, matched) if isinstance(n, int)), default=len(issues))
    complete = expected <= len(issues)
    return ParsedReport(
        scanner="radar", target=tgt, findings=findings, alerts=alerts,
        meta={"problems": total if isinstance(total, int) else None, "unchecked_sources": unchecked, "complete": complete},
    )
