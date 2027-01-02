-- Who stored each CVE's KEV and Vulnrichment values. Every batch and every exposure change is also in the audit log.
ALTER TABLE vuln_enrichment ADD COLUMN IF NOT EXISTS set_by text NOT NULL DEFAULT '';
