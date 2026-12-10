"""Release notes and upgrade risk for images with a newer release, shown in the inventory's Note column.

Written by hand from each project's release notes on CHECKED; it is not looked up live. An entry matches the exact
image that was running then (tag or digest prefix), so it disappears once the image changes.
"""

from __future__ import annotations

from typing import Any

CHECKED = "2026-12-08"


def _note(prefix: str, current: str, latest: str, risk: str, summary: str, risk_summary: str, url: str) -> tuple[str, dict[str, Any]]:
    return prefix, {"current": current, "latest": latest, "risk": risk, "summary": summary,
                    "risk_summary": risk_summary, "url": url, "checked": CHECKED}


NOTES: tuple[tuple[str, dict[str, Any]], ...] = (
    _note("docker.io/traefik:v3.7.19", "3.7.19", "3.7.21", "high",
          "3.7.20 fixes three advisories: Brotli memory exhaustion (high), credentials in debug logs (medium), "
          "trailing-dot TLS option bypass (medium). 3.7.21 rejects cross-provider references and fixes shared TLS options.",
          "Staying: exposed to an unauthenticated memory-exhaustion flaw if the Compress middleware is used. Upgrading: 3.7.21 "
          "stops following some symlinks in WASM plugin mounts and fails TLS options whose CA file cannot be read. "
          "3.8.1 also exists (minor release with its own migration guide).",
          "https://github.com/traefik/traefik/releases/tag/v3.7.21"),
    _note("ghcr.io/skyhook-io/radar:1.20.2", "1.20.2", "1.23.1", "medium",
          "Adds a Java4Shell check, Velero and Flux views, and controls for Secret access and risky actions; 1.23.1 fixes layout.",
          "Do not roll back on the same timeline store after 1.23.0. Signed-in users who can read a Pod can see the image's "
          "source repository and commit. With Radar Cloud and rbac.create=false the upgrade stops until role bindings exist.",
          "https://github.com/skyhook-io/radar/releases/tag/v1.23.0"),
    _note("fluent/fluent-bit@sha256:8db4e4fc1009", "5.2.0", "5.2.1", "low",
          "Hardens file operations against symlink traversal, validates compressed forward payloads, "
          "trims line breaks from bearer tokens, adds a faster CRI parser.",
          "Patch release, but it ships log collection on every node: confirm records still arrive after rollout.",
          "https://github.com/fluent/fluent-bit/releases/tag/v5.2.1"),
    _note("ghcr.io/fluxcd/helm-controller:v1.7.1", "1.7.1", "1.7.2", "low",
          "Fixes provider credential caching so a changed username or GCP identity provider takes effect at the next reconcile.",
          "Patch release. Check that HelmReleases report Ready afterwards.",
          "https://github.com/fluxcd/helm-controller/blob/v1.7.2/CHANGELOG.md"),
    _note("ghcr.io/fluxcd/notification-controller:v1.10.0", "1.10.0", "1.10.1", "low",
          "Fixes the provider credential cache key to include the GCP workload identity provider.",
          "Patch release. Check that alerts and receivers report Ready afterwards.",
          "https://github.com/fluxcd/notification-controller/blob/v1.10.1/CHANGELOG.md"),
    _note("docker.io/ollama/ollama@sha256:415339528987", "0.40.20", "0.40.21", "low",
          "Adds Qwen4-35B-A3B, bumps llama.cpp, adds a CUDA preset.",
          "No security fix listed. The llama.cpp bump can change model behaviour: rerun the evaluations.",
          "https://github.com/ollama/ollama/releases/tag/v0.40.21"),
    _note("localhost:32000/kubesearch-registry@sha256:8eda0db36f95", "3.1.2", "3.1.3", "medium",
          "Fixes two security issues (pull-through cache authentication; resource exhaustion from blob mount requests) "
          "and improves blob transfers, tag listing and garbage collection.",
          "Pull-through caches now need an HTTPS upstream for Bearer authentication. Your image is a local rebuild, "
          "so it must be rebuilt and rescanned.",
          "https://github.com/distribution/distribution/releases/tag/v3.1.3"),
)


def note_for(image: str) -> dict[str, Any] | None:
    for prefix, note in NOTES:
        # A tag prefix must end the reference or be followed by a digest, so v1.7.1 never matches v1.7.10.
        if image == prefix or image.startswith(prefix + "@") or ("@sha256:" in prefix and image.startswith(prefix)):
            return note
    return None
