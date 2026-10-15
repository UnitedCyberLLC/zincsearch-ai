"""Redact secrets and personal data before any text reaches a model, a prompt or a stored summary."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Order matters: specific shapes first so a generic key=value rule cannot hide which kind it was.
_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[A-Za-z0-9+/=\s]{20,}")),  # truncated block
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("kubesearch-token", re.compile(r"\bksat_[0-9a-f]{16}\.[A-Za-z0-9_-]{20,}\b")),
    ("bearer", re.compile(r"(?i)\b(authorization\s*[:=]\s*)?bearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("basic-auth", re.compile(r"(?i)\bauthorization\s*[:=]\s*basic\s+[A-Za-z0-9+/=]{8,}")),
    ("url-credentials", re.compile(r"\b([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")),
    ("secret-assignment", re.compile(
        r"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret|private[_-]?key|credential)[A-Za-z0-9_.-]*)"
        r"(\"?\s*[:=]\s*\"?)([^\s\"',;&]{3,})")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")),
]


@dataclass
class Redacted:
    text: str
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def redact(text: str) -> Redacted:
    counts: dict[str, int] = {}

    def bump(kind: str) -> None:
        counts[kind] = counts.get(kind, 0) + 1

    out = text
    for kind, pattern in _RULES:
        if kind == "secret-assignment":
            def repl(m: re.Match[str], kind: str = kind) -> str:
                bump(kind)
                return f"{m.group(1)}{m.group(2)}[REDACTED:{kind}]"
        elif kind == "url-credentials":
            def repl(m: re.Match[str], kind: str = kind) -> str:
                bump(kind)
                return f"{m.group(1)}[REDACTED:{kind}]@"
        elif kind == "bearer":
            def repl(m: re.Match[str], kind: str = kind) -> str:
                bump(kind)
                return f"{m.group(1) or ''}Bearer [REDACTED:{kind}]"
        else:
            def repl(m: re.Match[str], kind: str = kind) -> str:
                bump(kind)
                return f"[REDACTED:{kind}]"
        out = pattern.sub(repl, out)
    return Redacted(out, counts)
