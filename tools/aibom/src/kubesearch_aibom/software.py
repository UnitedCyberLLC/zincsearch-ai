"""Software dependency inventory: trivy output, enriched with what lockfiles know."""

from __future__ import annotations

import base64
import json
import re
import subprocess
import tomllib
from pathlib import Path
from typing import Any

SKIP_DIRS = ".venv,node_modules,web/node_modules,.git,dist,web/dist"

# Go module path prefixes whose producer is not the first path element.
_GO_PRODUCERS = {
    "golang.org/x": "The Go Authors",
    "google.golang.org": "Google LLC",
    "gopkg.in": None,
}


def run_trivy(repo: Path) -> dict[str, Any]:
    """Generate a CycloneDX inventory of lockfile dependencies with trivy."""
    out = subprocess.run(
        [
            "trivy", "fs", "--format", "cyclonedx", "--scanners", "license",
            "--include-dev-deps", "--skip-version-check", "-q",
            "--skip-dirs", SKIP_DIRS, str(repo),
        ],
        capture_output=True,
        check=True,
        text=True,
    ).stdout
    return json.loads(out)


def trivy_version(bom: dict[str, Any]) -> tuple[str, str]:
    for tool in bom.get("metadata", {}).get("tools", {}).get("components", []):
        if tool.get("name") == "trivy":
            return tool.get("name", "trivy"), tool.get("version", "unknown")
    return "trivy", "unknown"


def producer_from_purl(purl: str) -> str | None:
    """Best-effort producer for golang modules; None means unknown."""
    m = re.match(r"pkg:golang/([^@]+)@", purl)
    if not m:
        return None
    module = m.group(1).replace("%2F", "/")
    for prefix, name in _GO_PRODUCERS.items():
        if module.startswith(prefix):
            return name
    parts = module.split("/")
    if parts[0] == "github.com" and len(parts) >= 2:
        return parts[1]
    return None


def npm_hashes(lock: Path) -> dict[str, str]:
    """name@version -> sha512 hex, from package-lock integrity fields."""
    if not lock.is_file():
        return {}
    data = json.loads(lock.read_text())
    out: dict[str, str] = {}
    for key, pkg in (data.get("packages") or {}).items():
        if not key.startswith("node_modules/") or "integrity" not in pkg:
            continue
        name = key.split("node_modules/")[-1]
        integ = pkg["integrity"]
        if integ.startswith("sha512-"):
            out[f"{name}@{pkg.get('version')}"] = base64.b64decode(integ[7:]).hex()
    return out


def npm_licenses(lock: Path) -> dict[str, str]:
    """name@version -> license string recorded in package-lock."""
    if not lock.is_file():
        return {}
    data = json.loads(lock.read_text())
    out: dict[str, str] = {}
    for key, pkg in (data.get("packages") or {}).items():
        lic = pkg.get("license")
        if key.startswith("node_modules/") and isinstance(lic, str) and lic:
            out[f"{key.split('node_modules/')[-1]}@{pkg.get('version')}"] = lic
    return out


NPM_CACHE = "ai-bom/npm-metadata.json"


def _author_name(author: Any) -> str | None:
    """Name only; emails and URLs in author strings are personal data and are dropped."""
    if isinstance(author, dict):
        author = author.get("name")
    if not isinstance(author, str) or not author.strip():
        return None
    name = re.split(r"\s*[<(]", author.strip(), maxsplit=1)[0].strip()
    return name or None


def refresh_npm(repo: Path) -> int:
    """Record license and author for every locked npm package from an installed node_modules."""
    lock = repo / "web" / "package-lock.json"
    data = json.loads(lock.read_text())
    out: dict[str, dict[str, str | None]] = {}
    for key, pkg in sorted((data.get("packages") or {}).items()):
        if not key.startswith("node_modules/"):
            continue
        manifest = repo / "web" / key / "package.json"
        if not manifest.is_file():
            continue
        meta = json.loads(manifest.read_text())
        lic = meta.get("license")
        if isinstance(lic, dict):
            lic = lic.get("type")
        if not isinstance(lic, str) and isinstance(meta.get("licenses"), list) and meta["licenses"]:
            lic = (meta["licenses"][0] or {}).get("type")
        name = key.split("node_modules/")[-1]
        out[f"{name}@{pkg.get('version')}"] = {
            "license": lic if isinstance(lic, str) and lic else None,
            "producer": _author_name(meta.get("author")),
        }
    (repo / NPM_CACHE).write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    return len(out)


def npm_cache(repo: Path) -> dict[str, dict[str, str | None]]:
    p = repo / NPM_CACHE
    return json.loads(p.read_text()) if p.is_file() else {}


def license_entry(value: str) -> dict[str, Any]:
    """CycloneDX license choice for an SPDX id, an SPDX expression, or free text."""
    from cyclonedx.spdx import fixup_id, is_expression, is_supported_id

    fixed = fixup_id(value)
    if fixed and is_supported_id(fixed):
        return {"license": {"id": fixed}}
    if is_expression(value):
        return {"expression": value}
    return {"license": {"name": value}}


def uv_hashes(lock: Path) -> dict[str, str]:
    """name@version -> sha256 hex of the preferred artifact (wheel when present)."""
    if not lock.is_file():
        return {}
    data = tomllib.loads(lock.read_text())
    out: dict[str, str] = {}
    for pkg in data.get("package", []):
        arts = list(pkg.get("wheels") or [])
        sdist = pkg.get("sdist")
        if sdist:
            arts.append(sdist)
        for art in arts:
            h = art.get("hash", "")
            if h.startswith("sha256:"):
                out[f"{pkg['name'].lower()}@{pkg.get('version')}"] = h[7:]
                break
    return out


def _name_version(purl: str) -> tuple[str, str] | None:
    m = re.match(r"pkg:(npm|pypi)/(.+)@([^?#]+)", purl)
    if not m:
        return None
    name = m.group(2).replace("%40", "@").lower() if m.group(1) == "pypi" else m.group(2).replace("%40", "@")
    return name, m.group(3)


def enrich(bom: dict[str, Any], repo: Path) -> None:
    """Fill producer and hash where a lockfile or the purl proves them; flag the rest unknown."""
    npm = npm_hashes(repo / "web" / "package-lock.json")
    uv = uv_hashes(repo / "uv.lock")
    npm_lic = npm_licenses(repo / "web" / "package-lock.json")
    cache = npm_cache(repo)
    for comp in bom.get("components", []):
        purl = comp.get("purl", "")
        unknown: list[str] = []
        if comp["type"] == "application":  # a lockfile pseudo-application, not a package
            continue
        nv0 = _name_version(purl) if purl.startswith("pkg:npm/") else None
        cached = cache.get(f"{nv0[0]}@{nv0[1]}", {}) if nv0 else {}
        if not comp.get("manufacturer") and not comp.get("supplier"):
            producer = producer_from_purl(purl) or cached.get("producer")
            if producer:
                comp["manufacturer"] = {"name": producer}
                comp.setdefault("properties", []).append(
                    {"name": "kubesearch:producer-source",
                     "value": "npm-package-json-author" if cached.get("producer") == producer else "derived-from-purl"}
                )
            else:
                unknown.append("producer")
        if not comp.get("hashes"):
            nv = _name_version(purl)
            if nv and purl.startswith("pkg:npm/") and f"{nv[0]}@{nv[1]}" in npm:
                comp["hashes"] = [{"alg": "SHA-512", "content": npm[f"{nv[0]}@{nv[1]}"]}]
            elif nv and purl.startswith("pkg:pypi/") and f"{nv[0]}@{nv[1]}" in uv:
                comp["hashes"] = [{"alg": "SHA-256", "content": uv[f"{nv[0]}@{nv[1]}"]}]
            else:
                unknown.append("hash")
        if not comp.get("licenses"):
            nv = _name_version(purl)
            lic = (npm_lic.get(f"{nv[0]}@{nv[1]}") if nv else None) or cached.get("license")
            if nv and purl.startswith("pkg:npm/") and lic:
                comp["licenses"] = [license_entry(lic)]
            else:
                unknown.append("license")
        if unknown:
            comp.setdefault("properties", []).append(
                {"name": "kubesearch:unknown", "value": ",".join(unknown)}
            )
