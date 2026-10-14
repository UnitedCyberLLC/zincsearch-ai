"""Check a BOM against the CISA 2026 minimum elements, the G7 AI clusters and the repo registry."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packageurl import PackageURL

from . import g7
from .build import BOM_PATH, FP_PROP, SIG_PATH, fingerprint
from .inventory import Inventory, is_unknown
from .sign import verify as verify_signature

ALLOWED_SPEC = {"1.6", "1.7"}  # 1.5 and older are treated as deprecated for new SBOMs
PHASES = {"design", "pre-build", "build", "post-build", "operations", "discovery", "decommission"}
# IANA hash function textual names we accept, with the hex length each produces.
HASH_LEN = {"sha-256": 64, "sha-384": 96, "sha-512": 128, "sha3-256": 64, "sha3-384": 96, "sha3-512": 128}
WEAK_HASH = {"md5", "sha-1"}
TIMESTAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$")
SERIAL = re.compile(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@dataclass(frozen=True)
class Finding:
    rule: str
    level: str  # error | warn
    subject: str
    message: str

    def __str__(self) -> str:
        return f"{self.level.upper():5} {self.rule:22} {self.subject}: {self.message}"


def _props(c: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in c.get("properties", [])}


def _unknown(c: dict[str, Any]) -> set[str]:
    raw = _props(c).get("kubesearch:unknown", "")
    return {x for x in raw.split(",") if x}


def validate_document(doc: dict[str, Any], repo: Path | None = None, strict_signature: bool = True) -> list[Finding]:
    out: list[Finding] = []
    err = lambda rule, subj, msg: out.append(Finding(rule, "error", subj, msg))  # noqa: E731
    warn = lambda rule, subj, msg: out.append(Finding(rule, "warn", subj, msg))  # noqa: E731
    md = doc.get("metadata", {})

    # ---- SBOM metadata (CISA Data Fields: SBOM Metadata)
    authors = md.get("authors") or []
    if not authors or is_unknown(authors[0].get("name")):
        err("CISA-SBOM-AUTHOR", "metadata", "SBOM author name is missing")
    if doc.get("bomFormat") != "CycloneDX":
        err("CISA-FORMAT-NAME", "bom", f"unexpected format {doc.get('bomFormat')!r}")
    if doc.get("specVersion") not in ALLOWED_SPEC:
        err("CISA-FORMAT-VERSION", "bom", f"specVersion {doc.get('specVersion')!r} is not one of {sorted(ALLOWED_SPEC)}")
    phases = [lc.get("phase") for lc in md.get("lifecycles", [])]
    if not phases or phases[0] not in PHASES:
        err("CISA-GEN-CONTEXT", "metadata", "lifecycles[0].phase is missing or not a CycloneDX phase")
    if not TIMESTAMP.match(str(md.get("timestamp", ""))):
        err("CISA-TIMESTAMP", "metadata", "timestamp missing or not RFC 3339 / RFC 9557 compatible")
    tools = (md.get("tools") or {}).get("components", [])
    if not tools:
        err("CISA-TOOL", "metadata", "no SBOM tool recorded")
    for t in tools:
        if is_unknown(t.get("name")) or is_unknown(t.get("version")):
            err("CISA-TOOL", t.get("name", "?"), "tool name and version are both required")
    if not SERIAL.match(str(doc.get("serialNumber", ""))) or not isinstance(doc.get("version"), int) or doc["version"] < 1:
        err("CISA-SBOM-VERSION", "bom", "serialNumber (RFC 9562 UUID URN) and integer version >= 1 are required")

    # ---- Component data
    components = list(doc.get("components", []))
    target = md.get("component")
    all_components = ([target] if target else []) + components
    refs = {c["bom-ref"] for c in all_components if "bom-ref" in c}
    deps = {d["ref"]: d.get("dependsOn", []) for d in doc.get("dependencies", [])}

    for c in all_components:
        subj = c.get("bom-ref") or c.get("name", "?")
        unk = _unknown(c)
        if is_unknown(c.get("name")):
            err("CISA-C-NAME", subj, "name is missing")
        if is_unknown(c.get("version")) and "version" not in unk:
            err("CISA-C-VERSION", subj, "version missing and not declared unknown")
        if not (c.get("manufacturer") or c.get("supplier") or c.get("authors")) and "producer" not in unk:
            err("CISA-C-PRODUCER", subj, "producer missing and not declared unknown")
        purl = c.get("purl")
        if purl:
            try:
                PackageURL.from_string(purl)
            except ValueError:
                err("CISA-C-IDENTIFIER", subj, f"purl does not parse: {purl}")
        if not any(c.get(k) for k in ("purl", "cpe", "swid", "swhid", "omniborId")):
            err("CISA-C-IDENTIFIER", subj, "needs a purl, CPE, SWID, SWHID or OmniBOR identifier")
        if not c.get("licenses") and "license" not in unk:
            err("CISA-C-LICENSE", subj, "license missing and not declared unknown")
        hashes = c.get("hashes") or []
        if not hashes and "hash" not in unk:
            err("CISA-C-HASH", subj, "hash missing and not declared unknown")
        for h in hashes:
            alg = str(h.get("alg", "")).lower()
            val = str(h.get("content", ""))
            if alg in WEAK_HASH:
                err("CISA-C-HASH", subj, f"{alg} is not an approved algorithm")
            elif alg not in HASH_LEN:
                err("CISA-C-HASH", subj, f"unrecognised hash algorithm {h.get('alg')!r}")
            elif not re.fullmatch(r"[0-9a-f]{%d}" % HASH_LEN[alg], val):
                err("CISA-C-HASH", subj, f"{alg} value is not {HASH_LEN[alg]} lowercase hex characters")
        if subj not in deps:
            err("CISA-C-DEPENDENCY", subj, "no dependency entry (list an empty dependsOn if it has none)")

    # ---- Practices: coverage / explicit unknowns
    for ref, children in deps.items():
        if ref not in refs:
            err("CISA-COVERAGE", ref, "dependency entry for a component that is not listed")
        for child in children:
            if child not in refs:
                err("CISA-COVERAGE", ref, f"depends on {child}, which is not listed")
    if target and target.get("bom-ref") in deps:
        seen: set[str] = set()
        stack = [target["bom-ref"]]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(deps.get(cur, []))
        for ref in sorted(refs - seen):
            warn("CISA-COVERAGE", ref, "not reachable from the target component")

    # ---- G7 AI clusters
    for c in components:
        p = _props(c)
        kind = p.get("kubesearch:kind")
        subj = c.get("bom-ref", "?")
        unk = _unknown(c)
        for element in g7.ELEMENTS.get(kind or "", []):
            if g7.prop_name(kind, element) not in p and f"g7:{element}" not in unk:
                err("G7-ELEMENT", subj, f"{kind} element {element!r} is missing and not declared unknown")
        if kind in ("model", "dataset") and is_unknown(c.get("description")):
            err("G7-ELEMENT", subj, f"{kind} description is required")
        if kind == "model" and not c.get("externalReferences"):
            err("G7-ELEMENT", subj, "model needs at least one external reference (model card or website)")
        if kind in g7.NEEDS_COMPONENTS and not deps.get(subj):
            err("G7-ELEMENT", subj, f"{kind} must list its components (dependencies)")

    # ---- Schema, freshness, signature
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator

        version = {"1.6": SchemaVersion.V1_6, "1.7": SchemaVersion.V1_7}.get(doc.get("specVersion", ""))
        if version:
            e = JsonStrictValidator(version).validate_str(json.dumps(doc))
            if e is not None:
                err("SCHEMA", "bom", f"fails CycloneDX {doc['specVersion']} schema: {str(e.data)[:300]}")
    except ImportError:
        warn("SCHEMA", "bom", "cyclonedx-python-lib validation extras are not installed")

    stored = next((p["value"] for p in md.get("properties", []) if p["name"] == FP_PROP), None)
    if stored is None or stored != fingerprint(doc):
        err("BOM-FRESH", "bom", "content fingerprint does not match the document body")

    if repo is not None:
        ok, detail = verify_signature(repo)
        if ok is None:
            (err if strict_signature else warn)("CISA-SBOM-SIGNATURE", SIG_PATH, detail)
        elif not ok:
            err("CISA-SBOM-SIGNATURE", SIG_PATH, detail)
    return out


def check_registration(inv: Inventory) -> list[Finding]:
    """Every AI tool, skill, agent, model and MCP server in the repo must be registered."""
    repo = inv.root
    out: list[Finding] = []
    err = lambda rule, subj, msg: out.append(Finding(rule, "error", subj, msg))  # noqa: E731
    paths = {e.get("path"): e for e in inv.entries if e.get("path")}
    ids = [e["id"] for e in inv.entries]
    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        err("REG-ID", dup, "duplicate registry id")

    for e in inv.entries:
        if e.get("path") and not (repo / e["path"]).exists():
            err("REG-PATH", e["id"], f"path {e['path']} does not exist")

    for skill in sorted((repo / ".claude" / "skills").glob("*/SKILL.md")):
        rel = skill.parent.relative_to(repo).as_posix()
        if rel not in paths or paths[rel]["kind"] != "skill":
            err("REG-SKILL", rel, "skill is not registered in ai-bom/inventory.yaml")
    for agent in sorted((repo / ".claude" / "agents").glob("*.md")):
        rel = agent.relative_to(repo).as_posix()
        if rel not in paths or paths[rel]["kind"] != "agent":
            err("REG-AGENT", rel, "agent definition is not registered in ai-bom/inventory.yaml")

    lock = repo / "skills-lock.json"
    if lock.is_file():
        for name, info in (json.loads(lock.read_text()).get("skills") or {}).items():
            match = [e for e in inv.entries if e["kind"] == "skill" and e["name"] == name]
            if not match:
                err("REG-LOCK", name, "skills-lock.json lists a skill that is not registered")
            elif (match[0].get("properties") or {}).get("skills-lock-hash") != info.get("computedHash"):
                err("REG-LOCK", name, "registered skills-lock-hash differs from skills-lock.json")

    mcp = repo / ".mcp.json"
    if mcp.is_file():
        for name in (json.loads(mcp.read_text()).get("mcpServers") or {}):
            if not any(e["kind"] == "mcp-server" and (e.get("properties") or {}).get("mcp-name") == name for e in inv.entries):
                err("REG-MCP", name, ".mcp.json server is not registered (kind mcp-server, properties.mcp-name)")

    cfg = repo / "services" / "src" / "kubesearch" / "config.py"
    if cfg.is_file():
        tags = {(e.get("properties") or {}).get("ollama-tag") for e in inv.entries if e["kind"] == "model"}
        for m in re.finditer(r'^\s*(\w*MODEL\w*)\s*(?::[^=]+)?=\s*"([^"]+)"', cfg.read_text(), re.M | re.I):
            if m.group(2) not in tags:
                err("REG-MODEL", m.group(2), f"model referenced by {m.group(1)} in config.py is not registered (properties.ollama-tag)")

    images = {(e.get("properties") or {}).get("image") for e in inv.entries if e["kind"] == "infrastructure"}
    for manifest in sorted((repo / "k8s").glob("*.y*ml")):
        for m in re.finditer(r"^\s*(?:-\s+)?image:\s*[\"']?([^\s\"']+)", manifest.read_text(), re.M):
            if m.group(1) not in images:
                err("REG-IMAGE", m.group(1), f"image in {manifest.name} is not registered (kind infrastructure, properties.image)")
    return out
