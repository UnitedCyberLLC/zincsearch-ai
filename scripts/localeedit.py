#!/usr/bin/env python3
"""Edit the nested message objects in web/src/locales/*.ts without rewriting the files.

Used when the same keys must change in all four languages at once. Not part of the build.
Operations (paths are dotted): set, add, delete, rename. Strings may be wrapped onto a second line.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

BLOCK = re.compile(r'^(\s*)("?[\w-]+"?): \{$')
LEAF = re.compile(r'^(\s*)("?[\w-]+"?): (".*"|`.*`),?$')
WRAPPED = re.compile(r'^(\s*)("?[\w-]+"?):$')


def key_of(raw: str) -> str:
    return raw.strip('"')


class Doc:
    def __init__(self, path: Path):
        self.path = path
        self.lines = path.read_text().split("\n")

    def index(self):
        """Map dotted path -> (kind, start, end) where end is the last line of the entry."""
        out, stack = {}, []  # stack of (indent, key, start)
        i = 0
        while i < len(self.lines):
            line = self.lines[i]
            m = BLOCK.match(line)
            if m:
                indent = len(m.group(1))
                while stack and stack[-1][0] >= indent:
                    stack.pop()
                stack.append((indent, key_of(m.group(2)), i))
                i += 1
                continue
            m2 = re.match(r"^(\s*)\},?$", line)
            if m2 and stack:
                indent = len(m2.group(1))
                while stack and stack[-1][0] > indent:
                    stack.pop()
                if stack and stack[-1][0] == indent:
                    path = ".".join(k for _, k, _ in stack)
                    out[path] = ("block", stack[-1][2], i)
                    stack.pop()
                i += 1
                continue
            m3 = LEAF.match(line)
            w = WRAPPED.match(line)
            if m3 or (w and i + 1 < len(self.lines) and self.lines[i + 1].strip().startswith(('"', "`"))):
                m = m3 or w
                indent = len(m.group(1))
                trail = [k for ind, k, _ in stack if ind < indent]
                path = ".".join(trail + [key_of(m.group(2))])
                out[path] = ("leaf", i, i if m3 else i + 1)
                i += 1 if m3 else 2
                continue
            i += 1
        return out

    def _emit(self, indent: int, key: str, value) -> list[str]:
        pad = " " * indent
        k = key if re.match(r"^[A-Za-z_]\w*$", key) else json.dumps(key)
        if isinstance(value, dict):
            lines = [f"{pad}{k}: {{"]
            for kk, vv in value.items():
                lines += self._emit(indent + 2, kk, vv)
            return lines + [f"{pad}}},"]
        return [f"{pad}{k}: {json.dumps(value, ensure_ascii=False)},"]

    def set(self, path: str, value: str):
        kind, s, e = self.index()[path]
        assert kind == "leaf", path
        indent = len(self.lines[s]) - len(self.lines[s].lstrip())
        self.lines[s : e + 1] = self._emit(indent, path.split(".")[-1], value)

    def add(self, parent: str, key: str, value):
        idx = self.index()
        kind, s, e = idx[parent]
        assert kind == "block", parent
        if f"{parent}.{key}" in idx:
            return self.set(f"{parent}.{key}", value) if not isinstance(value, dict) else None
        indent = len(self.lines[e]) - len(self.lines[e].lstrip()) + 2
        self.lines[e:e] = self._emit(indent, key, value)

    def delete(self, path: str):
        idx = self.index()
        if path not in idx:
            return
        _, s, e = idx[path]
        del self.lines[s : e + 1]

    def rename(self, path: str, new: str):
        _, s, _ = self.index()[path]
        self.lines[s] = re.sub(r'^(\s*)("?[\w-]+"?)(:)', lambda m: f"{m.group(1)}{new}{m.group(3)}", self.lines[s], count=1)

    def save(self):
        self.path.write_text("\n".join(self.lines))
