"""Scanner, log and model text is untrusted data. Clean it before it is stored or shown."""

from __future__ import annotations

import re

# C0 and C1 control characters except tab and newline. ANSI escape sequences begin with ESC (0x1b).
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
# Unicode bidirectional controls can reorder text on screen (Trojan Source).
_BIDI = re.compile("[‪-‮⁦-⁩‎‏]")


def clean(value: object, limit: int = 2000) -> str:
    """Strip terminal control sequences and bidi controls, then truncate."""
    text = "" if value is None else str(value)
    text = _ANSI.sub("", text)
    text = _CONTROL.sub("", text)
    text = _BIDI.sub("", text)
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text
