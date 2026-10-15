"""pgvector store for runbooks and incident summaries, with provenance on every hit."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import psycopg
from pgvector import Vector
from pgvector.psycopg import register_vector

from .. import db
from . import chunk, guard
from .embed import Embedder

Conn = psycopg.Connection[dict[str, Any]]


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")


def _quarantine(conn: Conn, source: str, reason: str, text: str, actor: str, subject: str) -> None:
    conn.execute("INSERT INTO quarantined_chunks (source, reason, sha256, excerpt) VALUES (%s,%s,%s,%s)", (source, reason, _sha(text), text[:200]))
    db.audit(conn, actor, "memory.quarantine", "runbook", subject, {"reason": reason, "sha256": _sha(text)})


def ingest_runbook(conn: Conn, embedder: Embedder, slug: str, markdown: str, source_path: str, actor: str = "system",
                   origin: str = "runbook", source_url: str | None = None, distro: str | None = None, license: str | None = None) -> dict[str, Any]:
    """Store one runbook. Unchanged content is skipped; chunks the guard refuses are quarantined."""
    register_vector(conn)
    if not _SLUG.match(slug):
        raise ValueError(f"runbook slug {slug!r} must be lowercase letters, digits and hyphens")
    sha = _sha(markdown)
    existing = conn.execute("SELECT id, sha256 FROM runbooks WHERE slug=%s", (slug,)).fetchone()
    if existing and existing["sha256"] == sha:
        return {"slug": slug, "status": "unchanged", "chunks": 0, "quarantined": 0}

    # Everything that is stored, embedded or returned to a prompt is checked: the title and every
    # chunk's heading as well as its body. A heading is retrieved text like any other.
    title = chunk.title_of(markdown, slug)
    title_verdict = guard.inspect(title)
    if not title_verdict.ok:
        _quarantine(conn, f"runbook:{slug}", title_verdict.reason, title, actor, slug)
        return {"slug": slug, "status": "quarantined", "chunks": 0, "quarantined": 1}
    allowed, quarantined = [], 0
    for c in chunk.split(markdown):
        verdict = guard.inspect(f"{c.heading}\n{c.content}")
        if verdict.ok:
            allowed.append(c)
        else:
            quarantined += 1
            _quarantine(conn, f"runbook:{slug}", verdict.reason, f"{c.heading}\n{c.content}", actor, slug)
    vectors = embedder.embed([f"{c.heading}\n{c.content}" for c in allowed], "document") if allowed else []

    if existing:
        conn.execute("DELETE FROM runbook_chunks WHERE runbook_id=%s", (existing["id"],))
        conn.execute("UPDATE runbooks SET title=%s, source_path=%s, sha256=%s, updated_at=now(), origin=%s, source_url=%s, distro=%s, license=%s, "
                     "fetched_at=CASE WHEN %s = 'distro-doc' THEN now() END WHERE id=%s", (title, source_path, sha, origin, source_url, distro, license, origin, existing["id"]))
        rid = existing["id"]
    else:
        rid = conn.execute("INSERT INTO runbooks (slug, title, source_path, sha256, origin, source_url, distro, license, fetched_at) "
                           "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,CASE WHEN %s = 'distro-doc' THEN now() END) RETURNING id",
                           (slug, title, source_path, sha, origin, source_url, distro, license, origin)).fetchone()["id"]  # type: ignore[index]
    for c, v in zip(allowed, vectors):
        conn.execute("INSERT INTO runbook_chunks (runbook_id, ord, heading, content, embedding) VALUES (%s,%s,%s,%s,%s)", (rid, c.ord, c.heading, c.content, Vector(v)))
    db.audit(conn, actor, "runbook.ingest", "runbook", slug, {"chunks": len(allowed), "quarantined": quarantined})
    return {"slug": slug, "status": "updated" if existing else "created", "chunks": len(allowed), "quarantined": quarantined}


def ingest_dir(conn: Conn, embedder: Embedder, directory: Path, actor: str = "system") -> list[dict[str, Any]]:
    results = []
    for path in sorted(directory.glob("*.md")):
        with conn.transaction():
            results.append(ingest_runbook(conn, embedder, path.stem, path.read_text(), str(path), actor))
    return results


def search_runbooks(conn: Conn, embedder: Embedder, query: str, k: int = 4, distros: list[str] | None = None) -> list[dict[str, Any]]:
    """Nearest runbook chunks by cosine similarity. Each hit carries where it came from.

    Runbooks are always searched. Fetched distribution documentation is searched only for the named distributions
    (default: none), so a question about kind is not answered with minikube advice."""
    register_vector(conn)
    qv = Vector(embedder.embed([query], "query")[0])
    rows = conn.execute(
        """
        SELECT c.id AS chunk_id, r.slug, r.title, r.source_path, r.origin, r.source_url, r.distro, r.license,
               c.heading, c.content, 1 - (c.embedding <=> %s) AS score
        FROM runbook_chunks c JOIN runbooks r ON r.id = c.runbook_id
        WHERE r.origin = 'runbook' OR r.distro = ANY(%s)
        ORDER BY c.embedding <=> %s LIMIT %s
        """,
        (qv, distros or [], qv, min(max(k, 1), 20)),
    ).fetchall()
    return [{**r, "score": round(float(r["score"]), 4)} for r in rows]


def store_summary(conn: Conn, embedder: Embedder, *, alert_id: int | None, window_start: Any, window_end: Any, summary: str,
                  structured: dict[str, Any], model: str, prompt_hash: str, evidence: list[dict[str, Any]]) -> int:
    """Keep a validated summary so later questions can retrieve it. The guard applies to model text too."""
    register_vector(conn)
    verdict = guard.inspect(summary)
    vec = Vector(embedder.embed([summary], "document")[0]) if verdict.ok else None
    if not verdict.ok:
        conn.execute("INSERT INTO quarantined_chunks (source, reason, sha256, excerpt) VALUES (%s,%s,%s,%s)", ("summary", verdict.reason, _sha(summary), summary[:200]))
    from psycopg.types.json import Jsonb

    row = conn.execute(
        "INSERT INTO incident_summaries (alert_id, window_start, window_end, summary, structured, model, prompt_hash, evidence, embedding) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (alert_id, window_start, window_end, summary, Jsonb(structured), model, prompt_hash, Jsonb(evidence), vec),
    ).fetchone()
    return row["id"]  # type: ignore[index]


def search_summaries(conn: Conn, embedder: Embedder, query: str, k: int = 3) -> list[dict[str, Any]]:
    register_vector(conn)
    qv = Vector(embedder.embed([query], "query")[0])
    rows = conn.execute(
        "SELECT id, alert_id, window_start, window_end, summary, model, evidence, 1 - (embedding <=> %s) AS score "
        "FROM incident_summaries WHERE embedding IS NOT NULL ORDER BY embedding <=> %s LIMIT %s",
        (qv, qv, min(max(k, 1), 10)),
    ).fetchall()
    return [{**r, "score": round(float(r["score"]), 4)} for r in rows]
