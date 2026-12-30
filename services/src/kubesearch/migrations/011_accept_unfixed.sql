-- Vulnerabilities with no fixed version are accepted automatically. This moves the ones already open; ingest handles the rest.
UPDATE findings SET status = 'accepted', data = data || '{"auto_accepted": "no_fix"}'::jsonb
WHERE scanner IN ('trivy', 'grype') AND kind = 'vulnerability' AND status = 'open' AND coalesce(fixed_version, '') = '';
