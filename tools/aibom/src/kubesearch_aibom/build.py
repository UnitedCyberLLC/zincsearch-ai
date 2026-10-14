"""Assemble the CycloneDX 1.7 BOM from trivy output and the registry."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any

from . import g7
from .digest import ALGORITHM, path_digest
from .inventory import KINDS, Inventory, is_unknown
from .software import enrich, run_trivy, trivy_version

SPEC_VERSION = "1.7"
BOM_PATH = "ai-bom/kubesearch-ai.cdx.json"
SIG_PATH = BOM_PATH + ".sig"
FP_PROP = "kubesearch:content-sha256"

_SPDX_LIKE = re.compile(r"^[A-Za-z0-9.+-]+$")


def _license(value: Any) -> list[dict[str, Any]]:
    if is_unknown(value):
        return []
    if isinstance(value, dict):
        lic = {"name": value["name"]}
        if value.get("url"):
            lic["url"] = value["url"]
        return [{"license": lic}]
    if _SPDX_LIKE.match(str(value)):
        return [{"license": {"id": str(value)}}]
    return [{"license": {"name": str(value)}}]


def _ref(entry_id: str) -> str:
    return entry_id


def _prop(name: str, value: Any) -> dict[str, str]:
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return {"name": name, "value": value}


def entry_component(inv: Inventory, entry: dict[str, Any]) -> dict[str, Any]:
    kind = entry["kind"]
    unknown: list[str] = []
    comp: dict[str, Any] = {
        "bom-ref": _ref(entry["id"]),
        "type": KINDS[kind],
        "name": entry["name"],
    }
    if entry.get("description"):
        comp["description"] = entry["description"].strip()
    if is_unknown(entry.get("version")):
        unknown.append("version")
    else:
        comp["version"] = str(entry["version"])
    if is_unknown(entry.get("producer")):
        unknown.append("producer")
    else:
        comp["manufacturer"] = {"name": entry["producer"]}
    lic = _license(entry.get("license"))
    if lic:
        comp["licenses"] = lic
    else:
        unknown.append("license")

    ident = entry.get("identifiers") or {}
    if ident.get("purl"):
        comp["purl"] = ident["purl"]
    if ident.get("cpe"):
        comp["cpe"] = ident["cpe"]
    if ident.get("swhid"):
        comp["swhid"] = list(ident["swhid"])

    h = entry.get("hash")
    if entry.get("path"):
        comp["hashes"] = [{"alg": ALGORITHM, "content": path_digest(inv.root, entry["path"])}]
    elif isinstance(h, dict):
        comp["hashes"] = [{"alg": h["alg"], "content": h["value"].lower()}]
    else:
        unknown.append("hash")

    if entry.get("external_references"):
        comp["externalReferences"] = [
            {"type": r["type"], "url": r["url"]} for r in entry["external_references"]
        ]

    props = [_prop("kubesearch:kind", kind), _prop("kubesearch:origin", entry.get("origin", "third-party"))]
    if entry.get("path"):
        props.append(_prop("kubesearch:path", entry["path"]))
        props.append(_prop("kubesearch:hash-method", "kubesearch-dirhash-v1" if (inv.root / entry["path"]).is_dir() else "file-sha256"))
    for key, value in sorted((entry.get("properties") or {}).items()):
        props.append(_prop(f"kubesearch:{key}", value))

    gvals = entry.get("g7") or {}
    for element in g7.ELEMENTS.get(kind, []):
        value = gvals.get(element)
        if is_unknown(value):
            unknown.append(f"g7:{element}")
            continue
        if str(value).lower().startswith("unknown"):  # "unknown: <reason>" keeps the reason
            unknown.append(f"g7:{element}")
        props.append(_prop(g7.prop_name(kind, element), value))

    if kind == "model":
        card = entry.get("model_card") or {}
        if card:
            comp["modelCard"] = card
    if kind == "dataset" and entry.get("data"):
        comp["data"] = entry["data"]

    if unknown:
        props.append(_prop("kubesearch:unknown", ",".join(sorted(set(unknown)))))
    comp["properties"] = props
    return comp


def _resolve(dep: str, by_id: dict[str, Any], sw_names: dict[str, str]) -> str:
    if dep in by_id:
        return dep
    if dep in sw_names:
        return sw_names[dep]
    raise KeyError(f"depends_on target not found: {dep}")


def _own_go_module(repo: Path) -> str | None:
    gomod = repo / "go.mod"
    if gomod.is_file():
        m = re.search(r"^module\s+(\S+)", gomod.read_text(), re.M)
        return m.group(1) if m else None
    return None


def _software_index(components: list[dict[str, Any]]) -> dict[str, str]:
    """Shorthand `pypi:name` / `npm:name` / `golang:module` -> bom-ref."""
    idx: dict[str, str] = {}
    for c in components:
        m = re.match(r"pkg:(pypi|npm|golang)/([^@]+)@", c.get("purl", ""))
        if m:
            idx.setdefault(f"{m.group(1)}:{m.group(2).replace('%40', '@').lower()}", c["bom-ref"])
    return idx


def build_document(inv: Inventory, trivy_bom: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return the BOM without volatile fields (timestamp, serial, version)."""
    bom = copy.deepcopy(trivy_bom) if trivy_bom is not None else run_trivy(inv.root)
    t_name, t_version = trivy_version(bom)

    # Lockfile pseudo-applications are dropped; their direct dependencies hang off the target.
    apps = {c["bom-ref"] for c in bom["components"] if c["type"] == "application"}
    deps_in = {d["ref"]: d.get("dependsOn", []) for d in bom.get("dependencies", [])}
    root_ref = bom["metadata"]["component"]["bom-ref"]
    # The repository's own Go module is the target, not a dependency of it.
    own = _own_go_module(inv.root)
    own_refs = {
        c["bom-ref"] for c in bom["components"]
        if own and c.get("purl", "").split("@")[0] == f"pkg:golang/{own}" and not c.get("version")
    }
    sw_components = [c for c in bom["components"] if c["bom-ref"] not in apps | own_refs]
    enrich({"components": sw_components}, inv.root)
    target_deps: list[str] = []
    for app in sorted(apps):
        target_deps.extend(deps_in.get(app, []))
    for ref in sorted(own_refs):
        target_deps.extend(deps_in.get(ref, []))
    keep = {c["bom-ref"] for c in sw_components}
    target_deps = [d for d in target_deps if d in keep]
    dependencies: dict[str, list[str]] = {
        ref: sorted({c for c in children if c in keep})
        for ref, children in deps_in.items()
        if ref in keep
    }
    for c in sw_components:
        dependencies.setdefault(c["bom-ref"], [])

    by_id = inv.by_id()
    sw_names = _software_index(sw_components)
    entry_components = [entry_component(inv, e) for e in inv.entries]
    for e in inv.entries:
        dependencies[_ref(e["id"])] = sorted(
            {_resolve(d, by_id, sw_names) for d in (e.get("depends_on") or [])}
        )

    depended = {d for deps in dependencies.values() for d in deps}
    target_ref = inv.target["bom-ref"]
    top_level = sorted(
        {c["bom-ref"] for c in entry_components if c["bom-ref"] not in depended} | set(target_deps)
    )
    dependencies[target_ref] = top_level

    tgt = inv.target
    target = {
        "bom-ref": target_ref,
        "type": "application",
        "name": tgt["name"],
        "version": str(tgt["version"]),
        "description": tgt.get("description", "").strip(),
        "manufacturer": {"name": tgt["producer"]},
        "licenses": _license(tgt["license"]),
        "purl": tgt["purl"],
        "externalReferences": [
            {"type": "vcs", "url": tgt["vcs"]},
            {"type": "digital-signature", "url": SIG_PATH.split("/")[-1], "comment": "cosign detached signature (sign-blob)"},
        ],
        "properties": [
            _prop("kubesearch:unknown", "hash"),
            _prop("kubesearch:hash-note", "no built artifact exists at the pre-build phase"),
        ],
    }

    try:
        aibom_version = importlib_metadata.version("kubesearch-aibom")
    except importlib_metadata.PackageNotFoundError:
        aibom_version = "unknown"

    doc: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "metadata": {
            "lifecycles": [{"phase": inv.sbom.get("generation_context", "pre-build")}],
            "tools": {
                "components": [
                    {"type": "application", "name": t_name, "version": t_version,
                     "manufacturer": {"name": "Aqua Security Software Ltd."}},
                    {"type": "application", "name": "kubesearch-aibom", "version": aibom_version,
                     "manufacturer": {"name": tgt["producer"]}},
                ]
            },
            "authors": [{"name": inv.sbom["author"]}],
            "component": target,
            "properties": [
                _prop("cisa:minimum-elements", "2026 Minimum Elements for a Software Bill of Materials, v2.1 (2026-07-29)"),
                _prop("g7:sbom-for-ai", "G7 SBOM for AI - Minimum Elements (2026-05)"),
                _prop("kubesearch:inventory-schema", "kubesearch-aibom-inventory/1"),
            ],
        },
        "components": sorted(sw_components + entry_components, key=lambda c: c["bom-ref"]),
        "dependencies": [{"ref": r, "dependsOn": d} for r, d in sorted(dependencies.items())],
    }
    return doc


def fingerprint(doc: dict[str, Any]) -> str:
    d = copy.deepcopy(doc)
    for k in ("serialNumber", "version", "$schema"):
        d.pop(k, None)
    d["metadata"].pop("timestamp", None)
    d["metadata"]["properties"] = [p for p in d["metadata"]["properties"] if p["name"] != FP_PROP]
    blob = json.dumps(d, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


def finalize(doc: dict[str, Any], previous: dict[str, Any] | None) -> tuple[dict[str, Any], bool]:
    """Stamp serial, version, timestamp. Returns (doc, changed)."""
    fp = fingerprint(doc)
    if previous is not None:
        prev_fp = next(
            (p["value"] for p in previous.get("metadata", {}).get("properties", []) if p["name"] == FP_PROP),
            None,
        )
        if prev_fp == fp:
            return previous, False
    doc = copy.deepcopy(doc)
    doc["serialNumber"] = (previous or {}).get("serialNumber") or f"urn:uuid:{uuid.uuid4()}"
    doc["version"] = int((previous or {}).get("version", 0)) + 1
    doc["metadata"]["timestamp"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc["metadata"]["properties"].append(_prop(FP_PROP, fp))
    return doc, True


def write(repo: Path, doc: dict[str, Any]) -> Path:
    path = repo / BOM_PATH
    path.write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n")
    return path
