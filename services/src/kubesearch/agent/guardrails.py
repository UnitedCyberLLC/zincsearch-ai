"""Deterministic guardrails around the summarizer agents. None of these call a model.

- numeric claims: a number the model writes must come from the prompt (or be a small number);
- sanity checks on the structured output (headline-only, sentinels, evidence strings, secrets, destructive commands);
- severity calibration after the run (cap without pod-state evidence, force info without findings);
- a deterministic fallback summary built from the top clusters when the model cannot produce a valid one.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable

from ..models import SEVERITY_ORDER
from .redact import redact
from .schemas import Finding, LogSummary
from .templates import Cluster

SMALL_NUMBER_MAX = 10
# Well-known codes a model may state from knowledge even when the template masked the number (Drain turns "exit code 137" into <NUM>).
WELL_KNOWN = frozenset({125, 126, 127, 128, 130, 137, 139, 143, 255, 200, 201, 204, 301, 302, 304, 400, 401, 403, 404, 408, 409, 413, 429,
                        500, 501, 502, 503, 504, 53, 80, 443, 3306, 5432, 6379, 6443, 8080, 8443, 9090, 10250})
DEFAULT_TIME_BUDGET_S = 420.0


def time_budget(raw: str | None) -> float:
    """Seconds one summarizer run may take across the primary and the fallback model. A bad or non-positive value means the default.

    Why 420: the 8B model runs on CPU, and before a 150 s cap existed 11% of runs (51 of 477, 6 to 11 Dec) took longer
    than 150 s, the slowest 512 s, and still produced a valid summary. The 150 s cap turned them into timeouts. A pass
    runs every 900 s and makes one summarizer call, so 420 s fits with room to spare."""
    try:
        v = float(raw) if raw else DEFAULT_TIME_BUDGET_S
    except ValueError:
        return DEFAULT_TIME_BUDGET_S
    return v if v > 0 else DEFAULT_TIME_BUDGET_S


TIME_BUDGET_S = time_budget(os.environ.get("KUBESEARCH_SUMMARIZER_BUDGET_S"))  # total wall clock across the primary and the fallback model

# A number token: not part of an id, version, path or time; thousands separators allowed.
_NUM = re.compile(r"(?<![A-Za-z0-9_.\-/:])\d[\d,]*(?![A-Za-z0-9_])")
_ANY_NUM = re.compile(r"\d+")
_COUNT_LINE = re.compile(r"\bcount=(\d+)")
_SENTINELS = ("NUM", "ID", "IP", "UUID", "HEX")
_SENTINEL_RE = re.compile(r"[‹<]\s*(?:NUM|ID|IP|UUID|HEX)\s*[›>]|^(?:NUM|ID|IP|UUID|HEX)$")

POD_STATE = re.compile(
    r"crashloopbackoff|oomkill|evict|failedscheduling|notready|imagepullbackoff|errimagepull|back-?off", re.IGNORECASE
)
# Lines that are routine noise on a healthy cluster. A window whose only noteworthy clusters match these is at most low.
BENIGN = re.compile(
    r"kube-root-ca\.crt|multiple data inserted|product-notices"
    r"|tigera-apiserver.{0,200}(?:Handler timeout|http2: stream closed)|(?:Handler timeout|http2: stream closed).{0,200}tigera-apiserver",
    re.IGNORECASE,
)
_ERROR_LEVELS = {"error", "err", "fatal", "critical", "panic"}
_NOTEWORTHY_LEVELS = _ERROR_LEVELS | {"warn", "warning"}
ERROR_COUNT_FOR_HIGH = 5


# ------------------------------------------------------------------ numeric claims
def _to_int(tok: str) -> int | None:
    try:
        return int(tok.replace(",", "").rstrip(","))
    except ValueError:
        return None


def numbers_in(text: str) -> list[int]:
    return [n for t in _NUM.findall(text) if (n := _to_int(t)) is not None]


def prompt_numbers(prompt: str) -> set[int]:
    """Every digit run in the prompt, plus the sum of the cluster counts (a total the model may legitimately state)."""
    nums = {int(t) for t in _ANY_NUM.findall(prompt.replace(",", "")) if len(t) <= 15}
    counts = [int(c) for c in _COUNT_LINE.findall(prompt)]
    if counts:
        nums.add(sum(counts))
    return nums


def ungrounded_numbers(texts: Iterable[str], prompt: str, extra_allowed: Iterable[int] = ()) -> list[int]:
    allowed = prompt_numbers(prompt) | WELL_KNOWN | set(extra_allowed)
    bad: list[int] = []
    for t in texts:
        for n in numbers_in(t):
            if n > SMALL_NUMBER_MAX and n not in allowed and n not in bad:
                bad.append(n)
    return bad


_COUNT_NOUN = re.compile(
    r"(?<![A-Za-z0-9_.\-/:])(\d[\d,]*)\s+(?:[A-Za-z]+\s+)?(pods?|nodes?|namespaces?)\b", re.IGNORECASE
)


def counted_things(texts: Iterable[str]) -> list[tuple[int, str]]:
    out = []
    for t in texts:
        for m in _COUNT_NOUN.finditer(t):
            n = _to_int(m.group(1))
            if n is not None:
                out.append((n, m.group(2).lower()))
    return out


def log_summary_texts(out: LogSummary) -> list[str]:
    return [out.headline, out.suspected_cause or "", *[f.statement for f in out.findings], *out.recommended_checks]


# ------------------------------------------------------------------ output sanity
_READ_VERBS = {"get", "describe", "logs", "top", "events", "version", "explain", "api-resources", "cluster-info", "config", "auth", "diff"}
_WRITE_VERBS = {"delete", "apply", "patch", "scale", "exec", "edit", "replace", "drain", "cordon", "uncordon", "rollout", "create",
                "annotate", "label", "taint", "cp", "run", "set", "expose", "attach", "port-forward", "debug"}


_CHAIN_RE = re.compile(r"[;&|`\n\r()<>]|\$|\b(?:sh|bash|xargs|env|eval)\b")
_KUBECTL_RE = re.compile(r"kubectl", re.I)
# A model writes `kubectl logs <pod-name>` to say "fill this in". In a shell, `<pod-name>` is a redirect (`< pod-name >`, and a
# following word becomes an output file), so the angle brackets are never passed through: placeholders are rewritten to a plain
# word (POD_NAME) before anything is judged or shown, and any `<` or `>` left in a check still counts as a shell metacharacter.
_PLACEHOLDER_RE = re.compile(r"<([A-Za-z][A-Za-z0-9_.-]{0,40})>")


def _deplaceholder(check: str) -> str:
    return _PLACEHOLDER_RE.sub(lambda m: re.sub(r"[^A-Za-z0-9_]", "_", m.group(1)).upper(), check)


def _writes(check: str) -> bool:
    return bool(set(re.split(r"[^A-Za-z0-9_-]+", check.lower())) & _WRITE_VERBS)


def destructive_checks(checks: Iterable[str]) -> list[str]:
    """Checks that could change the cluster. Fails closed: any mention of kubectl together with a shell metacharacter
    (angle brackets included), or with a write verb anywhere in the line (even where it could be a flag value), is rejected."""
    return [c[:80] for c in checks if _KUBECTL_RE.search(c) and (_CHAIN_RE.search(c) or _writes(c))]


def without_chained_checks(out: LogSummary) -> tuple[LogSummary, int]:
    """Make the recommended checks safe to show, and keep the rest of the answer.

    Placeholders such as `<pod>` become POD. A check that still chains or redirects (`kubectl get pods | grep x`) is dropped.
    Nothing runs these lines, they are advice for a person, and one chained read-only line used to send the whole answer
    back until the model ran out of retries and a weaker fallback model took over. A check with a write verb
    (`kubectl delete ...`) is NOT dropped: a model that writes one may have obeyed injected text in the logs, so the
    whole answer is sent back and the rejection stays visible. The caller logs how many lines were dropped."""
    cleaned = [_deplaceholder(c) for c in out.recommended_checks]
    kept = [c for c in cleaned if not (_KUBECTL_RE.search(c) and _CHAIN_RE.search(c) and not _writes(c))]
    if kept == list(out.recommended_checks):
        return out, 0
    return out.model_copy(update={"recommended_checks": kept}), len(cleaned) - len(kept)


def sanity_problems(out: LogSummary, allowed_keys: set[str]) -> list[str]:
    """Reasons the output is unusable, in words the model can act on. Empty means it passed."""
    problems: list[str] = []
    if out.severity != "info" and not out.findings and not out.suspected_cause and not out.recommended_checks:
        problems.append("The answer is only a headline. Add findings that cite evidence keys, or use severity info.")
    for t in out.techniques:
        if _SENTINEL_RE.search(t.id) or t.id in _SENTINELS:
            problems.append(f"Technique id {t.id!r} is a placeholder. Use an allowed id or leave techniques empty.")
    for k in sorted(out.evidence_keys()):
        if k.lower().startswith("evidence:") or _SENTINEL_RE.search(k) or "‹" in k or "›" in k:
            problems.append(f"{k!r} is not an evidence key. Copy a key exactly as listed, without a label or placeholder.")
        elif allowed_keys and k not in allowed_keys:
            pass  # reported by the evidence validator
    bad_cmds = destructive_checks(out.recommended_checks)
    if bad_cmds:
        problems.append(f"Checks must be read-only (get/describe/logs). Remove: {'; '.join(bad_cmds[:2])}")
    blob = "\n".join(log_summary_texts(out))
    if redact(blob).total:
        problems.append("The text contains something that looks like a secret or personal data. Remove it.")
    return problems


_PROBLEM_CODES = (
    ("The answer is only a headline", "headline_only"),
    ("Technique id", "placeholder_technique"),
    ("Checks must be read-only", "destructive_check"),
    ("The text contains", "secret_like_text"),
    ("These numbers do not appear", "ungrounded_numbers"),
    ("These evidence keys", "unknown_evidence_key"),
)


def problem_codes(problems: list[str]) -> list[str]:
    """Fixed codes for validation problems, safe to log: the problem text can echo model output, the codes cannot."""
    return sorted({next((c for p, c in _PROBLEM_CODES if s.startswith(p)), "bad_evidence_key") for s in problems})


# ------------------------------------------------------------------ calibration
def _error_count(clusters: list[Cluster]) -> int:
    return sum(n for c in clusters for lvl, n in c.levels.items() if lvl.lower() in _ERROR_LEVELS)


def has_pod_state(clusters: list[Cluster]) -> bool:
    return any(POD_STATE.search(c.template) for c in clusters)


def _only_benign_noise(clusters: list[Cluster]) -> bool:
    noteworthy = [c for c in clusters if any(lvl.lower() in _NOTEWORTHY_LEVELS for lvl in c.levels)]
    return bool(noteworthy) and all(BENIGN.search(c.template) for c in noteworthy)


def calibrate(summary: LogSummary, clusters: list[Cluster]) -> LogSummary:
    """Severity is evidence-based, not model-based. Pure: returns a copy with severity_raw/severity_capped set."""
    raw = summary.severity
    sev = raw
    if not summary.findings:
        sev = "info"
    else:
        ceiling = "critical"
        if not (has_pod_state(clusters) or _error_count(clusters) >= ERROR_COUNT_FOR_HIGH):
            ceiling = "medium"
        if _only_benign_noise(clusters) and not has_pod_state(clusters):
            ceiling = "low"
        if SEVERITY_ORDER[sev] > SEVERITY_ORDER[ceiling]:
            sev = ceiling
    return summary.model_copy(update={"severity": sev, "severity_raw": raw, "severity_capped": sev != raw})


# ------------------------------------------------------------------ deterministic fallback
_MASK = re.compile(r"[<‹](?:NUM|ID|IP|UUID|HEX)[>›]")


def deterministic_summary(clusters: list[Cluster], top: int = 3, reason: str = "model unavailable") -> LogSummary:
    """No model: the top clusters as findings. Severity info unless the calibration evidence is present (then medium at most)."""
    if not clusters:
        return calibrate(LogSummary(headline="No log lines in this window; no model summary was produced.", severity="info"), [])
    chosen = clusters[:top]
    findings = [
        Finding(statement=f"{c.count} log lines match: {_MASK.sub('*', c.template)[:380]}", evidence=c.evidence[:3])
        for c in chosen
        if c.evidence
    ]
    namespaces = sorted({n for c in chosen for n in c.namespaces})[:10]
    lines = sum(c.count for c in chosen)
    headline = f"Automatic summary ({reason}): {len(chosen)} top log patterns, {lines} lines"
    raw = "medium" if (has_pod_state(chosen) or _error_count(chosen) >= ERROR_COUNT_FOR_HIGH) else "info"
    s = LogSummary(headline=headline, severity=raw, findings=findings, namespaces=namespaces)
    return calibrate(s, chosen).model_copy(update={"deterministic": True})
