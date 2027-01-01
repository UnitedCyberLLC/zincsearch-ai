-- Risk-based vulnerability management (CISA BOD 26-04). Urgency comes from four variables, not from a CVE count or a CVSS label:
-- asset exposure, KEV status, exploit automation and technical impact. The last three are public data about a CVE (CISA KEV
-- catalog, CISA Vulnrichment); exposure is a fact about the asset that only its owner can state.
CREATE TABLE IF NOT EXISTS vuln_enrichment (
    vuln_id          text PRIMARY KEY,
    kev              boolean NOT NULL DEFAULT false,
    kev_added        date,
    automatable      text CHECK (automatable IN ('yes', 'no')),
    technical_impact text CHECK (technical_impact IN ('partial', 'total')),
    source           text NOT NULL DEFAULT '',
    fetched_at       timestamptz NOT NULL DEFAULT now()
);

-- Exposure per scan target (an image). Nothing is public until someone with approve rights says so, and why.
CREATE TABLE IF NOT EXISTS asset_exposure (
    target   text NOT NULL,
    cluster  text NOT NULL DEFAULT '',
    exposure text NOT NULL CHECK (exposure IN ('public', 'internal')),
    reason   text NOT NULL DEFAULT '',
    set_by   text NOT NULL,
    set_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (target, cluster)
);
