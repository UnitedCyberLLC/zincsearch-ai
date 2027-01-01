-- Radar replaces k8sgpt as the cluster-health scanner. New reports are filed under scanner 'radar' (source 'radar' for alerts).
-- 'k8sgpt' stays in the constraint so the history of old rows remains readable; nothing writes it any more.
ALTER TABLE findings DROP CONSTRAINT findings_scanner_check;
ALTER TABLE findings ADD CONSTRAINT findings_scanner_check
    CHECK (scanner IN ('trivy','grype','cyclonedx','cosign','k8sgpt','radar','owasp-cve-lite','drift'));
-- Nothing reports k8sgpt findings any more, so none can be confirmed: close what is still open rather than leave it stale.
UPDATE findings SET status = 'resolved', resolved_at = now() WHERE scanner = 'k8sgpt' AND status = 'open';
UPDATE alerts SET status = 'resolved', updated_at = now() WHERE source = 'k8sgpt' AND status IN ('open', 'acknowledged', 'suppressed');
