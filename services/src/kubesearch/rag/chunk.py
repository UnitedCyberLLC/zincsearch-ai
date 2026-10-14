"""Split markdown into heading-scoped chunks small enough to embed and to quote."""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_CHARS = 1200
MIN_CHARS = 60
_HEADING = re.compile(r"^(#{1,3})\s+(.+?)\s*$")


@dataclass(frozen=True)
class Chunk:
    ord: int
    heading: str  # "Title > Section"
    content: str


def title_of(markdown: str, fallback: str) -> str:
    for line in markdown.splitlines():
        m = _HEADING.match(line)
        if m and len(m.group(1)) == 1:
            return m.group(2)
    return fallback


def split(markdown: str) -> list[Chunk]:
    sections: list[tuple[str, list[str]]] = []
    path: list[str] = []
    cur: list[str] = []
    cur_heading = ""
    in_fence = False
    for line in markdown.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
        m = None if in_fence else _HEADING.match(line)
        if m:
            if cur:
                sections.append((cur_heading, cur))
            level = len(m.group(1))
            path = path[: level - 1] + [m.group(2)]
            cur_heading, cur = " > ".join(path), []
        else:
            cur.append(line)
    if cur:
        sections.append((cur_heading, cur))

    chunks: list[Chunk] = []
    for heading, lines in sections:
        body = "\n".join(lines).strip()
        if not body:
            continue
        # Pack paragraphs up to MAX_CHARS; a single longer paragraph is split on lines.
        parts: list[str] = []
        buf = ""
        for para in re.split(r"\n\s*\n", body):
            for piece in ([para] if len(para) <= MAX_CHARS else _wrap(para)):
                if buf and len(buf) + len(piece) + 2 > MAX_CHARS:
                    parts.append(buf)
                    buf = piece
                else:
                    buf = f"{buf}\n\n{piece}" if buf else piece
        if buf:
            parts.append(buf)
        for part in parts:
            if len(part) >= MIN_CHARS:
                chunks.append(Chunk(len(chunks), heading or "Overview", part))
    return chunks


def _wrap(text: str) -> list[str]:
    out, buf = [], ""
    for line in text.splitlines():
        while len(line) > MAX_CHARS:
            out.append(line[:MAX_CHARS])
            line = line[MAX_CHARS:]
        if buf and len(buf) + len(line) + 1 > MAX_CHARS:
            out.append(buf)
            buf = line
        else:
            buf = f"{buf}\n{line}" if buf else line
    if buf:
        out.append(buf)
    return out
