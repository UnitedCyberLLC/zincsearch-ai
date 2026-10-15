"""Fetch the official documentation of a Kubernetes distribution into the local store.

Only the hosts in `distro.ALLOWED_HOSTS` are contacted, over https, with a small body limit, a pause between
requests and redirects followed only to another allowed host. The page text is reduced to headings, paragraphs,
lists and code blocks, checked by the memory guard like any retrieved text, and stored with its URL, licence and
fetch time. Fetched text is untrusted DATA: it reaches a prompt only inside <data> tags.
"""

from __future__ import annotations

import hashlib
import re
import time
import unicodedata
from html.parser import HTMLParser
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import httpx

from .. import db
from ..distro import ALLOWED_HOSTS, PROFILES, Source
from . import store
from .embed import Embedder

MAX_BYTES = 3 << 20
USER_AGENT = "kubesearch-docs/0.1 (self-hosted documentation retrieval; respects robots.txt of the sites it reads)"
PAUSE_S = 1.5  # canonical.com asks for a crawl delay
_SKIP = {"script", "style", "nav", "footer", "aside", "header", "noscript", "svg", "form", "button", "select", "iframe"}
_BLOCK = {"p", "div", "section", "article", "main", "li", "ul", "ol", "table", "tr", "dl", "dd", "dt", "blockquote"}


class FetchError(RuntimeError):
    pass


class _Text(HTMLParser):
    """Keep the main content of a documentation page as light markdown."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.skip = 0
        self.pre = 0
        self.in_main = 0
        self.saw_main = False
        self.heading: int | None = None
        self.buf: list[str] = []
        self.all: list[str] = []  # fallback when the page has no <main>/<article>

    def _flush(self, prefix: str = "") -> None:
        text = re.sub(r"[ \t\r\f\v]+", " ", "".join(self.buf)).strip()
        self.buf = []
        if text:
            (self.out if self.in_main else self.all).append(prefix + text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIP:
            self.skip += 1
            return
        if tag in ("main", "article"):
            self._flush()
            self.in_main += 1
            self.saw_main = True
        if self.skip:
            return
        if tag in ("h1", "h2", "h3", "h4"):
            self._flush()
            self.heading = int(tag[1])
        elif tag == "pre":
            self._flush()
            self.pre += 1
            self.buf.append("```\n")
        elif tag == "li":
            self._flush()
            self.buf.append("- ")
        elif tag in _BLOCK or tag == "br":
            self._flush()

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP:
            self.skip = max(0, self.skip - 1)
            return
        if self.skip:
            return
        if tag in ("h1", "h2", "h3", "h4") and self.heading:
            self._flush("#" * min(self.heading, 3) + " ")
            self.heading = None
        elif tag == "pre" and self.pre:
            self.pre -= 1
            self.buf.append("\n```")
            (self.out if self.in_main else self.all).append("".join(self.buf).strip())
            self.buf = []
        elif tag in ("main", "article"):
            self._flush()
            self.in_main = max(0, self.in_main - 1)
        elif tag in _BLOCK:
            self._flush()

    def handle_data(self, data: str) -> None:
        if not self.skip:
            self.buf.append(data if self.pre else re.sub(r"\s+", " ", data))

    def markdown(self) -> str:
        self._flush()
        return "\n\n".join(self.out if self.saw_main and self.out else self.all)


def html_to_markdown(html: str) -> str:
    p = _Text()
    p.feed(html)
    p.close()
    # Documentation sites put zero-width spaces after headings (anchor links). Format characters (zero-width, bidi
    # controls, tag characters) are removed from fetched text so none can hide anything; the guard still refuses any
    # that remain in other stored text.
    text = "".join(c for c in p.markdown() if unicodedata.category(c) != "Cf")
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def _check_url(url: str) -> None:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or host not in ALLOWED_HOSTS or parts.username or parts.password:
        raise FetchError(f"refused: {host or 'that URL'} is not an allowed documentation host")


def fetch(url: str, client: httpx.Client | None = None, max_redirects: int = 4) -> str:
    """GET one page as text. Redirects are followed by hand so each hop is checked against the allowlist."""
    own = client is None
    c = client or httpx.Client(timeout=20.0, follow_redirects=False, headers={"User-Agent": USER_AGENT})
    try:
        for _ in range(max_redirects + 1):
            _check_url(url)
            with c.stream("GET", url, headers={"User-Agent": USER_AGENT, "Accept": "text/html"}) as r:
                if r.status_code in (301, 302, 303, 307, 308):
                    url = urljoin(url, r.headers.get("location", ""))
                    continue
                if r.status_code != 200:
                    raise FetchError(f"HTTP {r.status_code}")
                if "html" not in r.headers.get("content-type", "").lower():
                    raise FetchError("not an HTML page")
                body = bytearray()
                for chunk in r.iter_bytes():
                    body += chunk
                    if len(body) > MAX_BYTES:
                        raise FetchError("page too large")
                return body.decode(r.encoding or "utf-8", errors="replace")
        raise FetchError("too many redirects")
    except httpx.HTTPError as e:
        raise FetchError(f"request failed ({type(e).__name__})") from None
    finally:
        if own:
            c.close()


def slug_for(distro: str, url: str) -> str:
    tail = re.sub(r"[^a-z0-9]+", "-", urlsplit(url).path.lower()).strip("-")[-40:].strip("-") or "index"
    return f"doc-{distro}-{tail}-{hashlib.sha256(url.encode()).hexdigest()[:6]}"[:80]


def ingest_source(conn: Any, embedder: Embedder, distro: str, src: Source, html: str, actor: str = "agent:docs") -> dict[str, Any]:
    md = html_to_markdown(html)
    if len(md) < 200:
        raise FetchError("the page had no readable content")
    # The distribution goes in the title so every hit says whose documentation it is.
    md = f"# {PROFILES[distro].name} · {md[2:]}" if md.startswith("# ") else f"# {PROFILES[distro].name}\n\n{md}"
    with conn.transaction():
        res = store.ingest_runbook(conn, embedder, slug_for(distro, src.url), md, src.url, actor, origin="distro-doc", source_url=src.url, distro=distro, license=src.license)
    return {**res, "url": src.url, "distro": distro, "characters": len(md)}


def fetch_distro(distro: str, embedder: Embedder, sleep: Callable[[float], None] = time.sleep, client: httpx.Client | None = None) -> list[dict[str, Any]]:
    """Fetch and store every source of one distribution. A failed page is reported, not fatal."""
    out: list[dict[str, Any]] = []
    for i, src in enumerate(PROFILES[distro].sources):
        if i:
            sleep(PAUSE_S)
        try:
            html = fetch(src.url, client)
            with db.connection() as conn:
                out.append(ingest_source(conn, embedder, distro, src, html))
        except FetchError as e:
            out.append({"url": src.url, "distro": distro, "status": "failed", "error": str(e)})
    return out


def main() -> None:  # pragma: no cover - entry point `kubesearch-docs`
    import argparse
    import json

    from ..config import get_settings
    from .embed import OllamaEmbedder

    ap = argparse.ArgumentParser(prog="kubesearch-docs", description="Fetch the official docs of Kubernetes distributions into the local store.")
    ap.add_argument("distro", nargs="*", help=f"any of: {', '.join(PROFILES)} (default: kubernetes and every distribution)")
    ap.add_argument("--list", action="store_true", help="print the sources and licences, fetch nothing")
    args = ap.parse_args()
    names = args.distro or list(PROFILES)
    unknown = [n for n in names if n not in PROFILES]
    if unknown:
        raise SystemExit(f"unknown distribution: {', '.join(unknown)}")
    if args.list:
        for n in names:
            for s in PROFILES[n].sources:
                print(f"{n:15} {s.license:12} {s.url}")
        return
    with db.pool().connection() as conn:
        db.migrate(conn)
    emb = OllamaEmbedder(get_settings())
    for n in names:
        print(json.dumps({n: fetch_distro(n, emb)}, indent=1))
