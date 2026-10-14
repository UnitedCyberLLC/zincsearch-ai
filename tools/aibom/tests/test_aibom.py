from __future__ import annotations

import copy
import json
from pathlib import Path

import yaml

from conftest import REGISTRY, TRIVY, git, rules
from kubesearch_aibom import build, digest, inventory, software
from kubesearch_aibom.validate import check_registration, validate_document


def comp(doc, ref):
    return next(c for c in doc["components"] if c["bom-ref"] == ref)


def test_clean_document_has_no_errors(doc):
    assert rules(validate_document(doc, repo=None)) == set()


def test_metadata_carries_the_cisa_fields(doc):
    md = doc["metadata"]
    assert md["authors"][0]["name"] == "Example Org"
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.7"
    assert md["lifecycles"][0]["phase"] == "pre-build"
    assert {t["name"] for t in md["tools"]["components"]} == {"trivy", "kubesearch-aibom"}
    assert all(t["version"] for t in md["tools"]["components"])
    assert doc["serialNumber"].startswith("urn:uuid:") and doc["version"] == 1


def test_lockfile_pseudo_applications_are_dropped_and_target_owns_the_deps(doc):
    names = {c["name"] for c in doc["components"]}
    assert "go.mod" not in names
    deps = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    assert "pkg:golang/github.com/example/lib@v1.2.3" in deps["app"]


def test_unknowns_are_declared_not_silent(doc):
    lib = comp(doc, "pkg:golang/github.com/example/lib@v1.2.3")
    unknown = next(p["value"] for p in lib["properties"] if p["name"] == "kubesearch:unknown")
    assert "hash" in unknown and "producer" not in unknown  # producer derived from the purl
    assert lib["manufacturer"]["name"] == "example"
    tgt = doc["metadata"]["component"]
    assert any(p["name"] == "kubesearch:unknown" and "hash" in p["value"] for p in tgt["properties"])


def test_directory_hash_is_recorded_for_skills(doc, repo):
    c = comp(doc, "skill/demo")
    assert c["hashes"][0]["alg"] == "SHA-256"
    assert c["hashes"][0]["content"] == digest.path_digest(repo, ".claude/skills/demo")


def test_missing_author_is_an_error(doc):
    doc["metadata"]["authors"] = []
    assert "CISA-SBOM-AUTHOR" in rules(validate_document(doc))


def test_deprecated_spec_version_is_an_error(doc):
    doc["specVersion"] = "1.4"
    assert "CISA-FORMAT-VERSION" in rules(validate_document(doc))


def test_weak_and_malformed_hashes(doc):
    c = comp(doc, "model/m")
    c["hashes"] = [{"alg": "MD5", "content": "b" * 32}]
    assert "CISA-C-HASH" in rules(validate_document(doc))
    c["hashes"] = [{"alg": "SHA-256", "content": "xyz"}]
    assert "CISA-C-HASH" in rules(validate_document(doc))


def test_undeclared_missing_producer_license_and_identifier(doc):
    c = comp(doc, "skill/demo")
    for k in ("manufacturer", "licenses", "purl"):
        c.pop(k)
    got = rules(validate_document(doc))
    assert {"CISA-C-PRODUCER", "CISA-C-LICENSE", "CISA-C-IDENTIFIER"} <= got


def test_bad_purl_is_rejected(doc):
    comp(doc, "skill/demo")["purl"] = "not-a-purl"
    assert "CISA-C-IDENTIFIER" in rules(validate_document(doc))


def test_dangling_dependency_and_missing_dependency_entry(doc):
    doc["dependencies"][0]["dependsOn"].append("ghost")
    assert "CISA-COVERAGE" in rules(validate_document(doc))
    doc["dependencies"] = [d for d in doc["dependencies"] if d["ref"] != "skill/demo"]
    assert "CISA-C-DEPENDENCY" in rules(validate_document(doc))


def test_stale_fingerprint_is_detected(doc):
    comp(doc, "skill/demo")["name"] = "changed"
    assert "BOM-FRESH" in rules(validate_document(doc))


def test_g7_model_elements_are_required(doc, inv, repo):
    reg = copy.deepcopy(REGISTRY)
    del reg["entries"][1]["g7"]["identifier"]
    (repo / "ai-bom" / "inventory.yaml").write_text(yaml.safe_dump(reg))
    d, _ = build.finalize(build.build_document(inventory.load(repo), copy.deepcopy(TRIVY)), None)
    errs = [f for f in validate_document(d) if f.rule == "G7-ELEMENT"]
    # a missing element is declared unknown by the builder, so it is explicit, not an error
    assert errs == []
    unknown = next(p["value"] for p in comp(d, "model/m")["properties"] if p["name"] == "kubesearch:unknown")
    assert "g7:identifier" in unknown
    # but stripping both the property and the declaration is an error
    c = comp(d, "model/m")
    c["properties"] = [p for p in c["properties"] if p["name"] != "kubesearch:unknown"]
    assert "G7-ELEMENT" in rules(validate_document(d))


def test_model_needs_an_external_reference(doc):
    comp(doc, "model/m").pop("externalReferences")
    assert "G7-ELEMENT" in rules(validate_document(doc))


def test_finalize_is_idempotent_and_bumps_version_on_change(inv, doc):
    again, changed = build.finalize(build.build_document(inv, copy.deepcopy(TRIVY)), doc)
    assert not changed and again is doc
    trivy2 = copy.deepcopy(TRIVY)
    trivy2["components"][1]["version"] = "v1.2.4"
    trivy2["components"][1]["purl"] = "pkg:golang/github.com/example/lib@v1.2.4"
    trivy2["components"][1]["bom-ref"] = "pkg:golang/github.com/example/lib@v1.2.4"
    trivy2["dependencies"][1]["dependsOn"] = ["pkg:golang/github.com/example/lib@v1.2.4"]
    trivy2["dependencies"][2]["ref"] = "pkg:golang/github.com/example/lib@v1.2.4"
    nxt, changed = build.finalize(build.build_document(inv, trivy2), doc)
    assert changed and nxt["version"] == 2 and nxt["serialNumber"] == doc["serialNumber"]


# ---------------------------------------------------------------- registration rules
def test_registered_repo_passes(inv):
    assert check_registration(inv) == []


def test_unregistered_skill_and_agent_are_flagged(repo):
    (repo / ".claude" / "skills" / "rogue").mkdir()
    (repo / ".claude" / "skills" / "rogue" / "SKILL.md").write_text("x")
    (repo / ".claude" / "agents" / "rogue.md").write_text("x")
    got = rules(check_registration(inventory.load(repo)))
    assert {"REG-SKILL", "REG-AGENT"} <= got


def test_skills_lock_must_match_registry(repo):
    (repo / "skills-lock.json").write_text(json.dumps({"version": 1, "skills": {"demo": {"computedHash": "abc"}}}))
    assert "REG-LOCK" in rules(check_registration(inventory.load(repo)))
    (repo / "skills-lock.json").write_text(json.dumps({"version": 1, "skills": {"other": {"computedHash": "abc"}}}))
    assert "REG-LOCK" in rules(check_registration(inventory.load(repo)))


def test_unregistered_mcp_server_model_and_image(repo):
    (repo / ".mcp.json").write_text(json.dumps({"mcpServers": {"fs": {"command": "x"}}}))
    cfg = repo / "services" / "src" / "kubesearch"
    cfg.mkdir(parents=True)
    (cfg / "config.py").write_text('DEFAULT_MODEL = "m:1"\nOTHER_MODEL: str = "ghost:9"\n')
    (repo / "k8s").mkdir()
    (repo / "k8s" / "d.yaml").write_text("spec:\n  containers:\n  - image: registry.example/app:1\n")
    findings = check_registration(inventory.load(repo))
    assert {"REG-MCP", "REG-MODEL", "REG-IMAGE"} <= rules(findings)
    assert [f.subject for f in findings if f.rule == "REG-MODEL"] == ["ghost:9"]


def test_missing_path_and_duplicate_id(repo):
    reg = copy.deepcopy(REGISTRY)
    reg["entries"][0]["path"] = ".claude/skills/missing"
    reg["entries"].append(copy.deepcopy(reg["entries"][1]))
    (repo / "ai-bom" / "inventory.yaml").write_text(yaml.safe_dump(reg))
    assert {"REG-PATH", "REG-ID"} <= rules(check_registration(inventory.load(repo)))


# ---------------------------------------------------------------- helpers
def test_directory_digest_ignores_gitignored_files_and_is_stable(repo):
    (repo / ".gitignore").write_text("*.bin\n")
    a = digest.path_digest(repo, ".claude/skills/demo")
    (repo / ".claude" / "skills" / "demo" / "big.bin").write_text("ignored")
    assert digest.path_digest(repo, ".claude/skills/demo") == a
    (repo / ".claude" / "skills" / "demo" / "SKILL.md").write_text("changed")
    assert digest.path_digest(repo, ".claude/skills/demo") != a


def test_producer_from_purl():
    f = software.producer_from_purl
    assert f("pkg:golang/github.com/gin-gonic/gin@v1.9.0") == "gin-gonic"
    assert f("pkg:golang/golang.org/x/crypto@v0.31.0") == "The Go Authors"
    assert f("pkg:golang/gopkg.in/yaml.v3@v3.0.1") is None
    assert f("pkg:npm/left-pad@1.0.0") is None


def test_author_name_drops_email_and_url():
    assert software._author_name("Ada Lovelace <ada@example.org> (https://x.example)") == "Ada Lovelace"
    assert software._author_name({"name": "Grace", "email": "g@example.org"}) == "Grace"
    assert software._author_name("") is None


def test_license_entry_forms():
    assert software.license_entry("MIT") == {"license": {"id": "MIT"}}
    assert software.license_entry("(MIT OR Apache-2.0)") == {"expression": "(MIT OR Apache-2.0)"}
    assert software.license_entry("SEE LICENSE IN LICENSE.txt")["license"]["name"]


def test_lockfile_hashes(tmp_path):
    web = tmp_path / "web"
    web.mkdir()
    (web / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/a": {"version": "1.0.0", "integrity": "sha512-AAAA"}}}))
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "Foo"\nversion = "2.0"\nwheels = [{ url = "u", hash = "sha256:' + "c" * 64 + '" }]\n')
    assert software.npm_hashes(web / "package-lock.json")["a@1.0.0"] == "000000"
    assert software.uv_hashes(tmp_path / "uv.lock")["foo@2.0"] == "c" * 64
