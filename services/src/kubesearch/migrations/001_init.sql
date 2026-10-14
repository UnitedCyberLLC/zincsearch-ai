-- KubeSearch AI core schema. PostgreSQL 18 + pgvector. Raw logs are NOT stored here (ADR-005):
-- they stay in ZincSearch. This database holds summaries, runbooks, findings and the audit trail.
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE alerts (
    id          bigserial PRIMARY KEY,
    fingerprint text        NOT NULL UNIQUE,
    title       text        NOT NULL,
    severity    text        NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    status      text        NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved','suppressed')),
    source      text        NOT NULL,                   -- k8sgpt | agent | cosign | manual | seed-demo
    namespace   text,
    workload    text,
    summary     text,                                   -- AI or scanner text. UNTRUSTED: render as text only.
    evidence    jsonb       NOT NULL DEFAULT '[]',      -- [{"index","doc_id"}] keys back to ZincSearch documents
    threat      jsonb       NOT NULL DEFAULT '[]',      -- [{"framework","id","name"}] ATT&CK / ATLAS tags
    count       integer     NOT NULL DEFAULT 1,
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alerts_status_sev ON alerts (status, severity, last_seen DESC);

CREATE TABLE findings (
    id            bigserial PRIMARY KEY,
    fingerprint   text        NOT NULL UNIQUE,
    scanner       text        NOT NULL CHECK (scanner IN ('trivy','grype','cyclonedx','cosign','k8sgpt')),
    kind          text        NOT NULL CHECK (kind IN ('vulnerability','signature','sbom','misconfiguration','analysis')),
    target        text        NOT NULL,                 -- image, file or resource the scanner looked at
    component     text,
    version       text,
    vuln_id       text,
    severity      text        NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    fixed_version text,
    title         text,
    status        text        NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved','accepted')),
    data          jsonb       NOT NULL DEFAULT '{}',    -- trimmed scanner fields
    source        text        NOT NULL DEFAULT 'ingest',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    resolved_at   timestamptz
);
CREATE INDEX findings_filter ON findings (status, severity, scanner);
CREATE INDEX findings_target ON findings (scanner, target);

CREATE TABLE approvals (
    id               bigserial PRIMARY KEY,
    alert_id         bigint REFERENCES alerts(id) ON DELETE SET NULL,
    level            smallint    NOT NULL CHECK (level IN (2, 3)),
    action           jsonb       NOT NULL,              -- typed action, validated by the application
    diff             text        NOT NULL,
    blast_radius     text        NOT NULL,
    rationale        text        NOT NULL,
    evidence         jsonb       NOT NULL DEFAULT '[]',
    created_by       text        NOT NULL,
    status           text        NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending','approved','rejected','expired','executed','failed')),
    decided_by       text,
    decided_at       timestamptz,
    decision_reason  text,
    executed_at      timestamptz,
    execution_result jsonb,
    expires_at       timestamptz NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    source           text        NOT NULL DEFAULT 'agent'
);
CREATE INDEX approvals_status ON approvals (status, created_at DESC);

-- Append-only, hash-chained. UPDATE, DELETE and TRUNCATE are refused by trigger.
CREATE TABLE audit_log (
    id           bigserial PRIMARY KEY,
    at           timestamptz NOT NULL DEFAULT now(),
    actor        text        NOT NULL,
    action       text        NOT NULL,
    subject_type text        NOT NULL,
    subject_id   text        NOT NULL,
    detail       jsonb       NOT NULL DEFAULT '{}',
    prev_hash    text        NOT NULL,
    hash         text        NOT NULL
);
CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- RAG: runbooks and incident summaries. Embeddings are nomic-embed-text (768 dimensions).
CREATE TABLE runbooks (
    id           bigserial PRIMARY KEY,
    slug         text        NOT NULL UNIQUE,
    title        text        NOT NULL,
    source_path  text        NOT NULL,
    sha256       text        NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE runbook_chunks (
    id         bigserial PRIMARY KEY,
    runbook_id bigint      NOT NULL REFERENCES runbooks(id) ON DELETE CASCADE,
    ord        integer     NOT NULL,
    heading    text        NOT NULL,
    content    text        NOT NULL,
    embedding  vector(768) NOT NULL,
    UNIQUE (runbook_id, ord)
);
CREATE INDEX runbook_chunks_embedding ON runbook_chunks USING hnsw (embedding vector_cosine_ops);

CREATE TABLE incident_summaries (
    id           bigserial PRIMARY KEY,
    alert_id     bigint REFERENCES alerts(id) ON DELETE SET NULL,
    window_start timestamptz NOT NULL,
    window_end   timestamptz NOT NULL,
    summary      text        NOT NULL,                  -- UNTRUSTED model text
    structured   jsonb       NOT NULL,                  -- the validated LogSummary
    model        text        NOT NULL,
    prompt_hash  text        NOT NULL,                  -- never the prompt itself
    evidence     jsonb       NOT NULL DEFAULT '[]',
    embedding    vector(768),
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX incident_summaries_embedding ON incident_summaries USING hnsw (embedding vector_cosine_ops);

-- Content the memory guard refused to store (prompt-injection patterns, oversize).
CREATE TABLE quarantined_chunks (
    id         bigserial PRIMARY KEY,
    source     text        NOT NULL,
    reason     text        NOT NULL,
    sha256     text        NOT NULL,
    excerpt    text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- AI telemetry (ADR-009): every model and tool call, never the raw prompt.
CREATE TABLE ai_calls (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    kind        text        NOT NULL,                   -- summarize | ask | embed
    model       text        NOT NULL,
    prompt_hash text        NOT NULL,
    redactions  integer     NOT NULL DEFAULT 0,
    latency_ms  integer     NOT NULL,
    outcome     text        NOT NULL,                   -- ok | invalid_output | error
    tools       jsonb       NOT NULL DEFAULT '[]',
    actor       text        NOT NULL DEFAULT 'system'
);
