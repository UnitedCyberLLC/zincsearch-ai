from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path

import pytest
import yaml

from kubesearch_aibom import build, inventory

TRIVY = {
    "metadata": {"timestamp": "2026-01-01T00:00:00+00:00", "component": {"bom-ref": "root-uuid", "type": "application", "name": "."},
                 "tools": {"components": [{"type": "application", "name": "trivy", "version": "0.75.0"}]}},
    "components": [
        {"bom-ref": "app-go", "type": "application", "name": "go.mod"},
        {"bom-ref": "pkg:golang/github.com/example/lib@v1.2.3", "type": "library", "name": "github.com/example/lib",
         "version": "v1.2.3", "purl": "pkg:golang/github.com/example/lib@v1.2.3", "licenses": [{"license": {"id": "MIT"}}]},
    ],
    "dependencies": [
        {"ref": "root-uuid", "dependsOn": ["app-go"]},
        {"ref": "app-go", "dependsOn": ["pkg:golang/github.com/example/lib@v1.2.3"]},
        {"ref": "pkg:golang/github.com/example/lib@v1.2.3", "dependsOn": []},
    ],
}

REGISTRY = {
    "schema": "kubesearch-aibom-inventory/1",
    "sbom": {"author": "Example Org", "generation_context": "pre-build"},
    "target": {"bom-ref": "app", "name": "app", "version": "1.0.0", "producer": "Example Org", "license": "Apache-2.0",
               "purl": "pkg:generic/app@1.0.0", "vcs": "https://example.org/app.git", "description": "demo"},
    "entries": [
        {"id": "skill/demo", "kind": "skill", "name": "demo", "version": "1.0.0", "producer": "Example Org",
         "license": "MIT", "origin": "first-party", "path": ".claude/skills/demo",
         "identifiers": {"purl": "pkg:generic/demo@1.0.0"}},
        {"id": "model/m", "kind": "model", "name": "m", "version": "1", "producer": "Example Org", "license": "Apache-2.0",
         "hash": {"alg": "SHA-256", "value": "a" * 64}, "identifiers": {"purl": "pkg:generic/m@1"},
         "description": "demo model", "external_references": [{"type": "website", "url": "https://example.org/m"}],
         "properties": {"ollama-tag": "m:1"},
         "g7": {"identifier": "m:1", "timestamp": "2026-01-01", "properties": {"parameters": "1B"},
                "input_output": {"inputs": ["text"]}, "training": "unknown"}},
    ],
}


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q")
    (tmp_path / ".claude" / "skills" / "demo").mkdir(parents=True)
    (tmp_path / ".claude" / "skills" / "demo" / "SKILL.md").write_text("---\nname: demo\n---\nhello\n")
    (tmp_path / ".claude" / "agents").mkdir()
    (tmp_path / "ai-bom").mkdir()
    (tmp_path / "ai-bom" / "inventory.yaml").write_text(yaml.safe_dump(REGISTRY))
    return tmp_path


@pytest.fixture
def inv(repo: Path) -> inventory.Inventory:
    return inventory.load(repo)


@pytest.fixture
def doc(inv: inventory.Inventory) -> dict:
    d, _ = build.finalize(build.build_document(inv, copy.deepcopy(TRIVY)), None)
    return d


def rules(findings, level: str = "error") -> set[str]:
    return {f.rule for f in findings if f.level == level}


def dumps(d: dict) -> str:
    return json.dumps(d)
