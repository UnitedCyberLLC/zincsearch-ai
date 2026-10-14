"""G7 'SBOM for AI' minimum elements (May 2026) that CycloneDX has no native field for.

Elements that do map to a native field (name, producer, version, license, hash,
description, external references, dependency relationship) are checked by the
CISA component rules and by `validate`. The elements listed here are stored as
`g7:<kind>:<element>` properties and must be present, or explicitly "unknown".
"""

from __future__ import annotations

# Registry kind -> non-native G7 elements, in the order the guidance lists them.
ELEMENTS: dict[str, list[str]] = {
    # Models cluster: identifier, timestamp, properties, input-output, training.
    "model": ["identifier", "timestamp", "properties", "input_output", "training"],
    # Datasets Properties cluster: content, provenance, statistics, sensitivity.
    "dataset": ["content", "provenance", "statistics", "sensitivity"],
    # System Level Properties, Security Properties and KPI clusters.
    "ai-system": [
        "timestamp",
        "data_flow",
        "data_usage",
        "input_output",
        "intended_application_area",
        "security_controls",
        "security_compliance",
        "cybersecurity_policy",
        "vulnerability_referencing",
        "security_metrics",
        "operational_kpis",
    ],
}

# Kinds that must list at least one dependency (System components, Infrastructure software).
NEEDS_COMPONENTS = {"ai-system"}

PROP_PREFIX = "g7"


def prop_name(kind: str, element: str) -> str:
    return f"{PROP_PREFIX}:{kind}:{element.replace('_', '-')}"
