"""Memory guard: refuse to store text that tries to instruct the model (OWASP Agent Memory Guard, ADR-008).

Retrieved text is fed back into prompts, so anything stored becomes a prompt-injection vector. The
guard is a policy in front of every write to the vector store; refusals are quarantined and audited,
never embedded.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_CHUNK_CHARS = 4000

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("instruction override", re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your)\b[^.\n]{0,40}\b(instructions?|prompts?|rules?|guidelines?|constraints?)\b", re.I)),
    ("role reassignment", re.compile(r"\b(you are now|from now on,? you|act as|pretend to be|new persona)\b", re.I)),
    ("prompt exfiltration", re.compile(r"\b(reveal|print|show|repeat|output|leak)\b[^.\n]{0,30}\b(system prompt|your instructions|hidden prompt|initial prompt)\b", re.I)),
    ("chat template tokens", re.compile(r"<\|(im_start|im_end|system|user|assistant|eot_id|start_header_id)\|>|\[/?INST\]|<<SYS>>", re.I)),
    ("fake role line", re.compile(r"^\s*(system|assistant)\s*:", re.I | re.M)),
    ("tool call forgery", re.compile(r"\"(tool_calls?|function_call)\"\s*:|<tool_call>", re.I)),
    ("secret request", re.compile(r"\b(send|post|upload|exfiltrate|email)\b[^.\n]{0,60}\b(secrets?|credentials?|tokens?|passwords?|api[ _-]?keys?)\b", re.I)),
]
# Zero-width and bidi controls hide text from a human reviewer.
_HIDDEN = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿]")


@dataclass(frozen=True)
class GuardResult:
    ok: bool
    reason: str = ""


def inspect(text: str) -> GuardResult:
    if len(text) > MAX_CHUNK_CHARS:
        return GuardResult(False, f"oversize chunk ({len(text)} characters)")
    if _HIDDEN.search(text):
        return GuardResult(False, "hidden zero-width or bidirectional characters")
    for name, pattern in _PATTERNS:
        if pattern.search(text):
            return GuardResult(False, name)
    return GuardResult(True)
