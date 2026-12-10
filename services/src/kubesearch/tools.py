"""The scanners and services the console depends on: what version is in use, whether a newer release exists, and
the text a person follows to upgrade.

Installed versions are never guessed. A version is known when a report says so, when something reports it
(`PUT /v1/tools/{id}/version`), or when the core can ask the tool itself (Ollama's API, the k8sgpt binary).
Otherwise the console shows "unknown". The newest release comes from GitHub's public releases API and is cached,
so the console does not call out on every page view.
"""

from __future__ import annotations

import os
import re
import subprocess
from urllib.parse import unquote
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from .config import Settings
from .repo import Conn, split_image

CACHE_TTL = timedelta(hours=24)
RETRY_AFTER_ERROR = timedelta(minutes=15)
# The releases page redirects to the newest release's tag. Unlike api.github.com, which allows an anonymous caller 60
# requests an hour per IP address, this is not rate limited that way, and the redirect costs one request.
LATEST = "https://github.com/{repo}/releases/latest"
_TAG = re.compile(r"/releases/tag/([^/?#]+)$")

# `how` is what a person does. The upgrade request carries this text; nothing here is ever executed.
TOOLS: dict[str, dict[str, Any]] = {
    "trivy": {"name": "Trivy", "group": "scanner", "repo": "aquasecurity/trivy",
              "how": "Install Trivy {to} from {url}, then re-run the scans and ingest the new reports."},
    "grype": {"name": "Grype", "group": "scanner", "repo": "anchore/grype",
              "how": "Install Grype {to} from {url}, then re-run the scans and ingest the new reports."},
    "cosign": {"name": "cosign", "group": "scanner", "repo": "sigstore/cosign",
               "how": "Install cosign {to} from {url}. Test `sign-blob`, `verify` and `aibom sign` against ai-bom/cosign.pub before relying on it."},
    "cyclonedx": {"name": "CycloneDX CLI", "group": "scanner", "repo": "CycloneDX/cyclonedx-cli",
                  "how": "Install the CycloneDX CLI {to} from {url}."},
    "k8sgpt": {"name": "k8sgpt", "group": "scanner", "repo": "k8sgpt-ai/k8sgpt",
               "how": "Pin the k8sgpt {to} image digest in Dockerfile.services, rebuild and scan kubesearch-services, push, roll out, then run scripts/bom.sh build and check. Release: {url}"},
    "owasp-cve-lite": {"name": "OWASP CVE Lite", "group": "scanner", "repo": "OWASP/cve-lite-cli",
                       "how": "Install OWASP CVE Lite {to} from {url}. Check that `scan --format json` output still ingests (kubesearch ingest owasp-cve-lite) before relying on it."},
    "flux": {"name": "Flux", "group": "gitops", "repo": "fluxcd/flux2",
             "how": "Install the flux CLI {to} from {url}, then run `flux check --pre`. To upgrade a cluster that runs Flux, re-run `flux install` (or `flux bootstrap`) with {to}, and check that every Kustomization and HelmRelease reports Ready."},
    "fluent-bit": {"name": "Fluent Bit", "group": "collection", "repo": "fluent/fluent-bit",
                   "how": "Pin the Fluent Bit {to} image digest in k8s/fluent-bit-daemonset.yaml, apply it, check the DaemonSet rolls out, then update ai-bom/inventory.yaml. Release: {url}"},
    "keep": {"name": "Keep", "group": "alerting", "repo": "keephq/keep", "needs": "keep",
             "how": "Update Keep to {to} on the cluster that runs it ({url}), then send a test alert from the console."},
    "mattermost": {"name": "Mattermost", "group": "alerting", "repo": "mattermost/mattermost", "needs": "mattermost",
                   "how": "Update Mattermost to {to} ({url}) following its own upgrade guide, then send a test message from the console."},
    "radar": {"name": "Radar", "group": "tooling", "repo": "skyhook-io/radar",
              "how": "Upgrade the radar Helm release in the radar namespace to {to} ({url}). Read the upgrade notes first, then open the UI."},
    "ollama": {"name": "Ollama", "group": "tooling", "repo": "ollama/ollama",
               "how": "Update Ollama to {to} on the node that runs it ({url}), then check the models are still loaded."},
}

_VER = re.compile(r"v?(\d+)\.(\d+)(?:\.(\d+))?")


def parse_version(v: str | None) -> tuple[int, int, int] | None:
    m = _VER.search(v or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else None


def compare(installed: str | None, latest: str | None) -> str:
    """current | update | major_upgrade | unknown. `major_upgrade` means the first number changes: read the notes first."""
    i, l = parse_version(installed), parse_version(latest)
    if not i or not l:
        return "unknown"
    if l <= i:
        return "current"
    return "major_upgrade" if l[0] > i[0] else "update"


def _detect_ollama(settings: Settings, client: httpx.Client) -> str | None:
    try:
        r = client.get(settings.ollama_url.rstrip("/") + "/api/version", timeout=3)
        r.raise_for_status()
        return str(r.json().get("version") or "") or None
    except (httpx.HTTPError, ValueError):
        return None


def _detect_k8sgpt() -> str | None:
    try:  # HOME is set because the container user has no home directory and k8sgpt tries to create one
        out = subprocess.run(["k8sgpt", "version"], capture_output=True, text=True, timeout=5, env={**os.environ, "HOME": "/tmp"}).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = _VER.search(out)
    if m:
        return m.group(0)
    # The official image's binary prints no version. The Dockerfile records the pinned release in this variable.
    baked = os.environ.get("KUBESEARCH_K8SGPT_VERSION", "")
    return baked if parse_version(baked) else None


def _detect_fluent_bit(kube: Any) -> str | None:
    """The DaemonSet's app.kubernetes.io/version label, which the manifest sets next to the digest-pinned image."""
    try:
        v = kube.workload_label("daemonset", "logging", "fluent-bit", "app.kubernetes.io/version") if kube is not None and hasattr(kube, "workload_label") else None
    except Exception:  # noqa: BLE001 - an unreachable cluster must not break the page
        return None
    return v if v and parse_version(v) else None


def _detect_keep(settings: Settings, client: httpx.Client) -> str | None:
    """Keep's backend reports its version at /about (keep_version). Builds without that route still publish it as the
    OpenAPI document's info.version, so that is the fallback."""
    try:
        from .notify import validate_url
        base, headers = settings.keep_url.rstrip("/"), {"X-API-KEY": settings.keep_api_key.get_secret_value()}
        for path, pick in (("/about", lambda j: j.get("keep_version")), ("/openapi.json", lambda j: (j.get("info") or {}).get("version"))):
            r = client.get(validate_url(base + path), headers=headers, timeout=4)
            if r.status_code != 200:
                continue
            v = str(pick(r.json()) or "")
            if parse_version(v):
                return v
    except Exception:  # noqa: BLE001
        pass
    return None


def _detect_flux(kube: Any) -> str | None:
    """The version label Flux puts on its own controllers (source-controller is always installed)."""
    try:
        v = kube.workload_label("deployment", "flux-system", "source-controller", "app.kubernetes.io/version") if kube is not None and hasattr(kube, "workload_label") else None
    except Exception:  # noqa: BLE001 - an unreachable cluster must not break the page
        return None
    return v if v and parse_version(v) else None


def _detect_radar(kube: Any) -> str | None:
    """The tag of the running Radar image (the chart puts no version label on its pods)."""
    try:
        images = kube.workload_images() if kube is not None and hasattr(kube, "workload_images") else []
    except Exception:  # noqa: BLE001 - an unreachable cluster must not break the page
        return None
    for w in images:
        tag = split_image(w["image"])["tag"]
        if w["namespace"] == "radar" and w["component"] == "radar" and parse_version(tag):
            return tag
    return None


def _detect_mattermost(settings: Settings, client: httpx.Client) -> str | None:
    """Only the server's address is used (never the webhook path, which is the credential). The ping answers with X-Version-Id."""
    try:
        from urllib.parse import urlsplit
        from .notify import validate_url
        u = urlsplit(settings.mattermost_webhook_url.get_secret_value())
        r = client.get(validate_url(f"{u.scheme}://{u.netloc}/api/v4/system/ping"), timeout=4)
        # The header is "12.1.0.<build>.<hash>.<flag>"; only the release number means anything to a person.
        v = parse_version(r.headers.get("x-version-id", ""))
        return ".".join(map(str, v)) if v else None
    except Exception:  # noqa: BLE001
        return None


def enabled_tools(settings: Settings) -> set[str]:
    """Tools that appear on the page: every scanner and service, and an alert channel only once it is configured."""
    from .notify import configured
    on = configured(settings)
    return {t for t, m in TOOLS.items() if not m.get("needs") or on.get(m["needs"])}


def record_detected(conn: Conn, settings: Settings, client: httpx.Client, kube: Any = None) -> None:
    """Ask the tools the core can reach for their own version and remember the answer."""
    on = enabled_tools(settings)
    found = [("ollama", _detect_ollama(settings, client)), ("k8sgpt", _detect_k8sgpt()), ("fluent-bit", _detect_fluent_bit(kube)), ("flux", _detect_flux(kube)), ("radar", _detect_radar(kube))]
    if "keep" in on:
        found.append(("keep", _detect_keep(settings, client)))
    if "mattermost" in on:
        found.append(("mattermost", _detect_mattermost(settings, client)))
    for tool, version in found:
        if version:
            conn.execute(
                "INSERT INTO tool_versions (tool, version, source) VALUES (%s,%s,'detected') "
                "ON CONFLICT (tool) DO UPDATE SET version=EXCLUDED.version, source='detected', reported_at=now()", (tool, version))


def set_reported_version(conn: Conn, tool: str, version: str) -> None:
    conn.execute(
        "INSERT INTO tool_versions (tool, version, source) VALUES (%s,%s,'reported') "
        "ON CONFLICT (tool) DO UPDATE SET version=EXCLUDED.version, source='reported', reported_at=now()", (tool, version[:40]))


def check_latest(conn: Conn, client: httpx.Client, force: bool = False, only: set[str] | None = None) -> None:
    """Refresh the cached newest release for every tool that has an upstream repo and a stale (or no) cache entry."""
    now = datetime.now(timezone.utc)
    cached = {r["tool"]: r for r in conn.execute("SELECT tool, checked_at, error FROM tool_latest").fetchall()}
    for tool, meta in TOOLS.items():
        if not meta["repo"] or (only is not None and tool not in only):
            continue
        row = cached.get(tool)
        if row and not force and now - row["checked_at"] < (RETRY_AFTER_ERROR if row["error"] else CACHE_TTL):
            continue
        latest = url = error = None
        try:
            r = client.get(LATEST.format(repo=meta["repo"]), timeout=8)
            m = _TAG.search(r.headers.get("location", "")) if r.is_redirect else None
            if not m:
                r.raise_for_status()
                raise ValueError("the releases page did not point at a release")
            latest = unquote(m.group(1))[:40]
            url = f"https://github.com/{meta['repo']}/releases/tag/{m.group(1)}"[:300]
        except (httpx.HTTPError, ValueError) as e:
            error = f"{type(e).__name__}: {str(e)[:150]}"
        # A failed lookup keeps the last release we did learn, so one bad hour does not blank the page.
        conn.execute(
            "INSERT INTO tool_latest (tool, latest, url, error, checked_at) VALUES (%s,%s,%s,%s,now()) "
            "ON CONFLICT (tool) DO UPDATE SET latest=COALESCE(EXCLUDED.latest, tool_latest.latest), url=COALESCE(EXCLUDED.url, tool_latest.url), "
            "error=EXCLUDED.error, checked_at=now()",
            (tool, latest, url, error))


def list_tools(conn: Conn, only: set[str] | None = None) -> list[dict[str, Any]]:
    installed = {r["tool"]: r for r in conn.execute("SELECT * FROM tool_versions").fetchall()}
    latest = {r["tool"]: r for r in conn.execute("SELECT * FROM tool_latest").fetchall()}
    pending = {r["subject"]: r["id"] for r in conn.execute("SELECT id, subject FROM governance_requests WHERE kind='tool_upgrade' AND status='pending'").fetchall()}
    out = []
    for tool, meta in TOOLS.items():
        if only is not None and tool not in only:
            continue
        i, l = installed.get(tool), latest.get(tool)
        status = "no_upstream" if not meta["repo"] else compare(i["version"] if i else None, l["latest"] if l else None)
        out.append({
            "id": tool, "name": meta["name"], "group": meta["group"],
            "installed": i["version"] if i else None, "installed_source": i["source"] if i else None,
            "latest": l["latest"] if l else None, "latest_url": l["url"] if l else None, "latest_published": l["published"] if l else None,
            "checked_at": l["checked_at"] if l else None, "check_error": l["error"] if l else None,
            "status": status, "upgrade_request": pending.get(tool),
        })
    return out


def upgrade_payload(tool_row: dict[str, Any]) -> dict[str, Any]:
    """What an upgrade request records. Built from the registry and the cached lookup, never from the caller."""
    meta = TOOLS[tool_row["id"]]
    to = tool_row["latest"] or "unknown"
    return {
        "tool": tool_row["id"], "name": meta["name"], "from": tool_row["installed"], "to": to,
        "major": tool_row["status"] == "major_upgrade", "release_url": tool_row["latest_url"],
        "instructions": meta["how"].format(to=to, url=tool_row["latest_url"] or "the project's releases page"),
    }
