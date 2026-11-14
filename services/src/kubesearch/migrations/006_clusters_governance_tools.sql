-- Findings carry the cluster they were found in; OWASP CVE Lite becomes a scanner; risk acceptances and tool
-- upgrade requests get their own governed table; tool versions are recorded with a cached "latest" lookup.

-- The cluster is NULL for rows ingested before this migration. The API reports those under the configured
-- cluster name, so nothing is guessed here.
ALTER TABLE findings ADD COLUMN cluster text;
CREATE INDEX findings_cluster ON findings (cluster, status, severity);

ALTER TABLE findings DROP CONSTRAINT findings_scanner_check;
ALTER TABLE findings ADD CONSTRAINT findings_scanner_check
    CHECK (scanner IN ('trivy','grype','cyclonedx','cosign','k8sgpt','owasp-cve-lite'));

-- Risk acceptance and tool-upgrade requests. Deliberately NOT the approvals table: that one is limited to the two
-- cluster actions an approver may release (restart a pod, scale a deployment). These requests change a finding's
-- status or record a decision; they never touch the cluster, and a tool_upgrade is a record, never an execution.
CREATE TABLE governance_requests (
    id                bigserial PRIMARY KEY,
    kind              text        NOT NULL CHECK (kind IN ('risk_acceptance','tool_upgrade')),
    subject           text        NOT NULL,             -- finding fingerprint, or tool id
    payload           jsonb       NOT NULL DEFAULT '{}', -- server-built: finding snapshot, or from/to versions and instructions
    reason            text        NOT NULL,
    requested_by      text        NOT NULL,
    requested_by_user text,
    status            text        NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending','approved','rejected','expired','revoked')),
    decided_by        text,
    decided_at        timestamptz,
    decision_reason   text,
    request_expires_at timestamptz NOT NULL,            -- a request nobody decides lapses
    valid_until       timestamptz,                      -- risk_acceptance only: when the waiver ends
    created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX governance_requests_status ON governance_requests (kind, status, created_at DESC);
CREATE INDEX governance_requests_subject ON governance_requests (kind, subject, status);

-- What version of each tool is in use, and where that came from. `source` says how we know, so the console can
-- show "unknown" instead of a guess.
CREATE TABLE tool_versions (
    tool        text PRIMARY KEY,
    version     text,
    source      text NOT NULL,
    reported_at timestamptz NOT NULL DEFAULT now()
);

-- Cached lookup of the newest release, so the console does not call out on every page view.
CREATE TABLE tool_latest (
    tool       text PRIMARY KEY,
    latest     text,
    published  timestamptz,
    url        text,
    error      text,
    checked_at timestamptz NOT NULL DEFAULT now()
);
