from __future__ import annotations

import psycopg
import pytest

from kubesearch import db as dbmod


def test_migrations_apply_once_and_create_the_schema(pg_url):
    with psycopg.connect(pg_url, autocommit=False) as conn:
        dbmod.migrate(conn)
        assert dbmod.migrate(conn) == [], "a second run applies nothing"
        tables = {r[0] for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname='public'")}
    assert {"alerts", "findings", "approvals", "audit_log", "runbooks", "runbook_chunks",
            "incident_summaries", "quarantined_chunks", "ai_calls", "schema_migrations"} <= tables


def test_pgvector_and_hnsw_index_exist(db):
    ext = db.execute("SELECT extname FROM pg_extension WHERE extname='vector'").fetchone()
    assert ext
    idx = {r["indexname"] for r in db.execute("SELECT indexname FROM pg_indexes WHERE indexdef ILIKE '%hnsw%'")}
    assert {"runbook_chunks_embedding", "incident_summaries_embedding"} <= idx


def test_audit_log_is_hash_chained_and_append_only(db):
    with db.transaction():
        a = dbmod.audit(db, "session:alice", "approval.approve", "approval", 1, {"reason": "ok"})
        b = dbmod.audit(db, "agent:summarizer", "approval.create", "approval", 2)
    assert b > a
    assert dbmod.verify_audit(db) == {"ok": True, "entries": 2, "broken_at": None}

    for sql in ("UPDATE audit_log SET actor='mallory'", "DELETE FROM audit_log", "TRUNCATE audit_log"):
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            db.execute(sql)
        db.rollback()


def test_a_tampered_audit_log_is_detected(db):
    with db.transaction():
        dbmod.audit(db, "a", "x", "t", 1)
        dbmod.audit(db, "b", "y", "t", 2)
        dbmod.audit(db, "c", "z", "t", 3)
    db.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_change")
    db.execute("UPDATE audit_log SET actor='mallory' WHERE id=2")
    db.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_change")
    db.commit()
    result = dbmod.verify_audit(db)
    assert result["ok"] is False and result["broken_at"] == 2


def test_check_constraints_reject_bad_values(db):
    with pytest.raises(psycopg.errors.CheckViolation):
        db.execute("INSERT INTO alerts (fingerprint,title,severity,source) VALUES ('f','t','catastrophic','x')")
    db.rollback()
    with pytest.raises(psycopg.errors.CheckViolation):
        db.execute("INSERT INTO approvals (level,action,diff,blast_radius,rationale,created_by,expires_at) "
                   "VALUES (4,'{}','d','b','r','a',now())")
    db.rollback()
