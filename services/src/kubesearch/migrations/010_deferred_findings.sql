-- Fixable vulnerabilities that wait on an upstream release or on application packages policy leaves alone are deferred for 30 days
-- (see deferral.py). Existing open rows get a window that starts now; new rows get theirs at ingest.
UPDATE findings
SET data = data || jsonb_build_object('deferred', jsonb_build_object(
        'reason', CASE WHEN target NOT LIKE 'localhost:32000/kubesearch-%' THEN 'upstream-release' ELSE 'application-package' END,
        'since', to_jsonb(now()::text), 'until', to_jsonb((now() + interval '30 days')::text)))
WHERE scanner = 'trivy' AND kind = 'vulnerability' AND status IN ('open', 'accepted')
  AND coalesce(fixed_version, '') <> ''
  AND NOT (target LIKE 'localhost:32000/kubesearch-%' AND data->>'class' = 'os-pkgs')
  AND NOT (data ? 'deferred');
