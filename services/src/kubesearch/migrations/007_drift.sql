-- Drift configuration checks: a comparison of the manifests in the repository with the objects running in the
-- cluster becomes a scanner ("drift") whose results are findings of kind "drift".
ALTER TABLE findings DROP CONSTRAINT findings_scanner_check;
ALTER TABLE findings ADD CONSTRAINT findings_scanner_check
    CHECK (scanner IN ('trivy','grype','cyclonedx','cosign','k8sgpt','owasp-cve-lite','drift'));

ALTER TABLE findings DROP CONSTRAINT findings_kind_check;
ALTER TABLE findings ADD CONSTRAINT findings_kind_check
    CHECK (kind IN ('vulnerability','signature','sbom','misconfiguration','analysis','drift'));
