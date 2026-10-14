"""PostgreSQL access: a small pool, migrations, and the hash-chained audit log."""

from __future__ import annotations

import hashlib
import json
from contextlib import contextmanager
from importlib import resources
from typing import Any, Iterator

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from .config import get_settings

_pool: ConnectionPool | None = None
MIGRATION_LOCK = 4_242_001  # pg_advisory_lock key


def pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        _pool = ConnectionPool(
            get_settings().database_url.get_secret_value(),
            min_size=1,
            max_size=8,
            kwargs={"row_factory": dict_row},
            open=True,
        )
    return _pool


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None


@contextmanager
def connection() -> Iterator[psycopg.Connection[dict[str, Any]]]:
    with pool().connection() as conn:
        yield conn


def jsonb(value: Any) -> Jsonb:
    return Jsonb(value)


def migrate(conn: psycopg.Connection[Any]) -> list[str]:
    """Apply pending migrations in order. Safe to run from several replicas at once."""
    applied: list[str] = []
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_lock(%s)", (MIGRATION_LOCK,))
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
        )
        conn.commit()
        done = {r[0] if not isinstance(r, dict) else r["version"] for r in conn.execute("SELECT version FROM schema_migrations")}
        files = sorted(
            (f for f in resources.files("kubesearch.migrations").iterdir() if f.name.endswith(".sql")),
            key=lambda f: f.name,
        )
        for f in files:
            if f.name in done:
                continue
            with conn.transaction():
                conn.execute(f.read_text())  # type: ignore[arg-type]
                conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (f.name,))
            applied.append(f.name)
    finally:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_unlock(%s)", (MIGRATION_LOCK,))
        conn.commit()
    return applied


# ------------------------------------------------------------------ audit log
GENESIS = "0" * 64
AUDIT_LOCK = 4_242_002


def _audit_hash(prev: str, at_iso: str, actor: str, action: str, subject_type: str, subject_id: str, detail: Any) -> str:
    body = json.dumps([prev, at_iso, actor, action, subject_type, subject_id, detail], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def audit(
    conn: psycopg.Connection[dict[str, Any]],
    actor: str,
    action: str,
    subject_type: str,
    subject_id: str | int,
    detail: dict[str, Any] | None = None,
) -> int:
    """Append one entry inside the caller's transaction. Entries are chained by hash."""
    detail = detail or {}
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK,))
    prev_row = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev = prev_row["hash"] if prev_row else GENESIS
    now = conn.execute("SELECT now() AS t").fetchone()["t"]  # type: ignore[index]
    at_iso = now.isoformat()
    digest = _audit_hash(prev, at_iso, actor, action, subject_type, str(subject_id), detail)
    row = conn.execute(
        "INSERT INTO audit_log (at, actor, action, subject_type, subject_id, detail, prev_hash, hash) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (now, actor, action, subject_type, str(subject_id), Jsonb(detail), prev, digest),
    ).fetchone()
    return row["id"]  # type: ignore[index]


def verify_audit(conn: psycopg.Connection[dict[str, Any]]) -> dict[str, Any]:
    """Recompute the chain. Returns {"ok": bool, "entries": n, "broken_at": id|None}."""
    prev = GENESIS
    n = 0
    for row in conn.execute("SELECT * FROM audit_log ORDER BY id"):
        want = _audit_hash(prev, row["at"].isoformat(), row["actor"], row["action"], row["subject_type"], row["subject_id"], row["detail"])
        if row["prev_hash"] != prev or row["hash"] != want:
            return {"ok": False, "entries": n, "broken_at": row["id"]}
        prev = row["hash"]
        n += 1
    return {"ok": True, "entries": n, "broken_at": None}
