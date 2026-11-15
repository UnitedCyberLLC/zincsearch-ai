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
from .repo import Conn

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
    "owasp-cve-lite": {"name": "OWASP CVE Lite", "group": "scanner", "repo": None,
                       "how": "OWASP CVE Lite has no upstream release feed the console can check. Update the local script by hand."},
    "fluent-bit": {"name": "Fluent Bit", "group": "collection", "repo": "fluent/fluent-bit",
                   "how": "Pin the Fluent Bit {to} image digest in k8s/fluent-bit-daemonset.yaml, apply it, check the DaemonSet rolls out, then update ai-bom/inventory.yaml. Release: {url}"},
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
    return m.group(0) if m else None


def record_detected(conn: Conn, settings: Settings, client: httpx.Client) -> None:
    """Ask the tools the core can reach for their own version and remember the answer."""
    for tool, version in (("ollama", _detect_ollama(settings, client)), ("k8sgpt", _detect_k8sgpt())):
        if version:
            conn.execute(
                "INSERT INTO tool_versions (tool, version, source) VALUES (%s,%s,'detected') "
                "ON CONFLICT (tool) DO UPDATE SET version=EXCLUDED.version, source='detected', reported_at=now()", (tool, version))


def set_reported_version(conn: Conn, tool: str, version: str) -> None:
    conn.execute(
        "INSERT INTO tool_versions (tool, version, source) VALUES (%s,%s,'reported') "
        "ON CONFLICT (tool) DO UPDATE SET version=EXCLUDED.version, source='reported', reported_at=now()", (tool, version[:40]))


def check_latest(conn: Conn, client: httpx.Client, force: bool = False) -> None:
    """Refresh the cached newest release for every tool that has an upstream repo and a stale (or no) cache entry."""
    now = datetime.now(timezone.utc)
    cached = {r["tool"]: r for r in conn.execute("SELECT tool, checked_at, error FROM tool_latest").fetchall()}
    for tool, meta in TOOLS.items():
        if not meta["repo"]:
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


def list_tools(conn: Conn) -> list[dict[str, Any]]:
    installed = {r["tool"]: r for r in conn.execute("SELECT * FROM tool_versions").fetchall()}
    latest = {r["tool"]: r for r in conn.execute("SELECT * FROM tool_latest").fetchall()}
    pending = {r["subject"]: r["id"] for r in conn.execute("SELECT id, subject FROM governance_requests WHERE kind='tool_upgrade' AND status='pending'").fetchall()}
    out = []
    for tool, meta in TOOLS.items():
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
