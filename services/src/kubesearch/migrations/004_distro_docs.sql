-- Fetched documentation sits beside the runbooks so one search covers both. Each row says where it came from.
ALTER TABLE runbooks
    ADD COLUMN origin      text NOT NULL DEFAULT 'runbook' CHECK (origin IN ('runbook','distro-doc')),
    ADD COLUMN source_url  text,
    ADD COLUMN distro      text,
    ADD COLUMN license     text,
    ADD COLUMN fetched_at  timestamptz;
CREATE INDEX runbooks_origin_distro ON runbooks (origin, distro);
