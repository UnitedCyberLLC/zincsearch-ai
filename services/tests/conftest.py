from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import time
from collections.abc import Iterator

import psycopg
import pytest
from psycopg.rows import dict_row

IMAGE = "pgvector/pgvector:pg18"


def _docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


@pytest.fixture(scope="session")
def pg_url() -> Iterator[str]:
    """A throwaway PostgreSQL 18 + pgvector container for the whole test session."""
    if not _docker_ok():
        pytest.skip("docker is not available")
    password = secrets.token_hex(16)
    name = f"ks-test-pg-{secrets.token_hex(4)}"
    run = subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", name, "-e", f"POSTGRES_PASSWORD={password}",
         "-e", "POSTGRES_DB=kubesearch", "-p", "127.0.0.1::5432", IMAGE],
        capture_output=True, text=True,
    )
    if run.returncode != 0:
        pytest.skip(f"cannot start {IMAGE}: {run.stderr.strip()[:200]}")
    try:
        port = subprocess.run(["docker", "port", name, "5432/tcp"], capture_output=True, text=True).stdout.strip().split(":")[-1]
        url = f"postgresql://postgres:{password}@127.0.0.1:{port}/kubesearch"
        deadline = time.time() + 60
        while True:
            try:
                with psycopg.connect(url, connect_timeout=2):
                    break
            except psycopg.OperationalError:
                if time.time() > deadline:
                    raise
                time.sleep(0.5)
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


@pytest.fixture
def db(pg_url: str, monkeypatch: pytest.MonkeyPatch) -> Iterator[psycopg.Connection]:
    """A migrated database with empty tables for each test."""
    from kubesearch import config, db as dbmod

    monkeypatch.setenv("KUBESEARCH_DATABASE_URL", pg_url)
    config.get_settings.cache_clear()
    dbmod.close_pool()
    with psycopg.connect(pg_url, row_factory=dict_row, autocommit=False) as conn:
        dbmod.migrate(conn)
        conn.execute("DROP TRIGGER IF EXISTS audit_log_no_change ON audit_log")
        conn.execute("DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log")
        conn.execute(
            "TRUNCATE alerts, findings, approvals, audit_log, runbooks, runbook_chunks, incident_summaries, "
            "quarantined_chunks, ai_calls, mcp_calls, notifications, agents, governance_requests, tool_versions, tool_latest RESTART IDENTITY CASCADE"
        )
        conn.execute("CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_log_immutable()")
        conn.execute("CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable()")
        conn.commit()
    conn = psycopg.connect(pg_url, row_factory=dict_row)
    try:
        yield conn  # type: ignore[misc]
    finally:
        # A test that leaves a transaction open would block the next test's TRUNCATE.
        conn.rollback()
        conn.close()
        dbmod.close_pool()
