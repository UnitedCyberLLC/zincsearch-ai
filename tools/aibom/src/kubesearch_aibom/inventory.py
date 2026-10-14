"""Load the AI-BOM registry (ai-bom/inventory.yaml)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SCHEMA = "kubesearch-aibom-inventory/1"
UNKNOWN = "unknown"

# Kinds the registry accepts. Everything that is an AI tool, skill, agent,
# model, MCP server, dataset or AI system must be one of these.
KINDS = {
    "skill": "library",
    "agent": "application",
    "tool": "application",
    "model": "machine-learning-model",
    "mcp-server": "application",
    "dataset": "data",
    "ai-system": "application",
    "infrastructure": "container",
}


@dataclass
class Inventory:
    root: Path
    sbom: dict[str, Any]
    target: dict[str, Any]
    entries: list[dict[str, Any]] = field(default_factory=list)

    def by_id(self) -> dict[str, dict[str, Any]]:
        return {e["id"]: e for e in self.entries}


def load(repo: Path, path: str = "ai-bom/inventory.yaml") -> Inventory:
    data = yaml.safe_load((repo / path).read_text())
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"{path}: expected schema {SCHEMA}")
    return Inventory(
        root=repo,
        sbom=data.get("sbom") or {},
        target=data.get("target") or {},
        entries=data.get("entries") or [],
    )


def is_unknown(value: Any) -> bool:
    return value is None or value == "" or str(value).lower() == UNKNOWN
