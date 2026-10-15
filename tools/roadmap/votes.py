#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Render the roadmap vote chart: open `feature-request` issues ranked by their 👍 reactions.

GitHub strips scripts from a README, so a chart cannot take clicks. Votes are reactions on issues; this
script turns them into docs/roadmap-votes.svg, which the README embeds and a scheduled workflow refreshes.

    uv run tools/roadmap/votes.py --repo OWNER/NAME [--token-env GITHUB_TOKEN] [--out docs/roadmap-votes.svg]
    uv run tools/roadmap/votes.py --input issues.json          # offline, for tests and previews

Issue titles are written by strangers: everything that reaches the SVG is XML-escaped and length-limited.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

LABEL = "feature-request"
TOP = 10
WIDTH, ROW, LEFT, BAR_MAX = 760, 34, 24, 250
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f‪-‮⁦-⁩​-‏﻿]")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


@dataclass(frozen=True)
class Request:
    number: int
    title: str
    votes: int
    comments: int


def clean(text: str, limit: int) -> str:
    text = _CONTROL.sub("", str(text)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def parse_issues(raw: list[dict]) -> list[Request]:
    """Open issues only (pull requests also appear in the issues API and are skipped), ranked by 👍."""
    out = []
    for i in raw:
        if "pull_request" in i or i.get("state", "open") != "open":
            continue
        reactions = i.get("reactions") or {}
        votes = reactions.get("+1", 0)
        if not isinstance(votes, int) or isinstance(votes, bool) or votes < 0:
            votes = 0
        out.append(Request(int(i["number"]), clean(i.get("title", ""), 200), votes, int(i.get("comments", 0) or 0)))
    return sorted(out, key=lambda r: (-r.votes, -r.comments, r.number))


def render(requests: list[Request], repo: str, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    shown = requests[:TOP]
    rows = max(len(shown), 1)
    height = 92 + rows * ROW + 24
    top_votes = max((r.votes for r in shown), default=0) or 1
    stamp = now.strftime("%Y-%m-%d")
    safe_repo = escape(clean(repo, 100))
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" viewBox="0 0 {WIDTH} {height}" role="img" aria-labelledby="t d">',
        f'<title id="t">Most requested features</title>',
        f'<desc id="d">Open feature requests ranked by thumbs-up reactions, as of {stamp}. '
        + (", ".join(f"#{r.number} {escape(clean(r.title, 60))}: {r.votes}" for r in shown) or "There are no open requests yet.")
        + "</desc>",
        '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#22d3ee"/><stop offset="1" stop-color="#8b5cf6"/></linearGradient></defs>',
        f'<rect width="{WIDTH}" height="{height}" rx="10" fill="#101318"/>',
        f'<text x="{LEFT}" y="38" fill="#e3e8ef" font-family="Open Sans, Segoe UI, Helvetica, Arial, sans-serif" font-size="18" font-weight="700">Most requested features</text>',
        f'<text x="{LEFT}" y="60" fill="#a9b3c1" font-family="Open Sans, Segoe UI, Helvetica, Arial, sans-serif" font-size="12">Open issues labelled {LABEL}, ranked by 👍 · updated {stamp} · vote at github.com/{safe_repo}/issues</text>',
    ]
    if not shown:
        parts.append(f'<text x="{LEFT}" y="104" fill="#a9b3c1" font-family="Open Sans, Segoe UI, Helvetica, Arial, sans-serif" font-size="14">No requests yet. Open one and add the first 👍.</text>')
    for i, r in enumerate(shown):
        y = 92 + i * ROW
        w = max(4, round(BAR_MAX * r.votes / top_votes)) if r.votes else 2
        label = escape(f"#{r.number}  {clean(r.title, 46)}")
        parts += [
            f'<text x="{LEFT}" y="{y + 15}" fill="#e3e8ef" font-family="Open Sans, Segoe UI, Helvetica, Arial, sans-serif" font-size="13">{label}</text>',
            f'<rect x="{LEFT + 400}" y="{y + 3}" width="{w}" height="16" rx="3" fill="url(#g)"/>',
            f'<text x="{LEFT + 400 + w + 8}" y="{y + 16}" fill="#a9b3c1" font-family="Open Sans, Segoe UI, Helvetica, Arial, sans-serif" font-size="12">{r.votes}</text>',
        ]
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def fetch(repo: str, token: str | None) -> list[dict]:
    if not _REPO.match(repo):
        raise SystemExit(f"--repo must look like OWNER/NAME, got {repo!r}")
    issues: list[dict] = []
    for page in range(1, 6):
        url = f"https://api.github.com/repos/{repo}/issues?labels={LABEL}&state=open&per_page=100&page={page}"
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "kubesearch-roadmap-votes"})
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                batch = json.load(r)
        except urllib.error.HTTPError as e:
            raise SystemExit(f"GitHub answered HTTP {e.code} for {repo}; is the repository public and the token valid?")
        issues += batch
        if len(batch) < 100:
            break
    return issues


def default_repo() -> str:
    url = subprocess.run(["git", "config", "--get", "remote.origin.url"], capture_output=True, text=True).stdout.strip()
    m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?$", url)
    if not m:
        raise SystemExit("cannot work out the repository; pass --repo OWNER/NAME")
    return m.group(1)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", help="OWNER/NAME (default: from git remote origin)")
    ap.add_argument("--input", type=Path, help="read issues from this JSON file instead of GitHub")
    ap.add_argument("--out", type=Path, default=Path("docs/roadmap-votes.svg"))
    ap.add_argument("--token-env", default="GITHUB_TOKEN", help="environment variable holding a token (optional)")
    args = ap.parse_args(argv)
    repo = args.repo or ("example/repo" if args.input and not args.repo else default_repo())
    raw = json.loads(args.input.read_text()) if args.input else fetch(repo, os.environ.get(args.token_env))
    svg = render(parse_issues(raw), repo)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(svg)
    print(f"wrote {args.out} ({len(parse_issues(raw))} open requests)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
