from __future__ import annotations

import json
from pathlib import Path

import pytest

from kubesearch.ingest import ReportError, parse_report
from kubesearch.ingest import cosign, cyclonedx, grype, k8sgpt, trivy
from kubesearch.textutil import clean

FIX = Path(__file__).parent / "fixtures"


def load(name: str):
    return json.loads((FIX / name).read_text())


# ------------------------------------------------------------------ trivy (real report)
def test_trivy_real_report():
    r = trivy.parse(load("trivy-fs.json"))
    assert r.scanner == "trivy" and r.target == "example-repo"
    assert len(r.findings) == 11
    assert {f.severity for f in r.findings} == {"critical", "high", "medium"}
    f = next(f for f in r.findings if f.severity == "critical")
    assert f.kind == "vulnerability" and f.vuln_id and f.component and f.version
    assert f.target == "example-repo", "findings hang off the artifact, the lockfile is recorded as the layer"
    assert f.data["layer"] in ("go.mod", "uv.lock", "web/package-lock.json")
    assert r.meta["vulnerabilities"] == 11


def test_trivy_target_override_and_missing_artifact():
    r = trivy.parse(load("trivy-fs.json"), target="registry.example/shop:1")
    assert {f.target for f in r.findings} == {"registry.example/shop:1"}
    with pytest.raises(ReportError, match="ArtifactName"):
        trivy.parse({"Results": []})
    with pytest.raises(ReportError):
        trivy.parse({"nope": 1})
    with pytest.raises(ReportError):
        trivy.parse([1, 2])


def test_trivy_never_stores_secret_values():
    secret = "AKIAIOSFODNN7EXAMPLE-super-secret-match"
    report = {"ArtifactName": "img", "Results": [{"Target": "app/.env", "Secrets": [{"RuleID": "aws-access-key-id", "Match": secret, "Severity": "CRITICAL"}]}]}
    r = trivy.parse(report)
    blob = json.dumps([f.model_dump() for f in r.findings])
    assert secret not in blob and "AKIA" not in blob
    assert r.findings[0].title.startswith("1 secret(s) detected") and r.findings[0].severity == "high"


def test_trivy_misconfigurations_skip_passes_and_k8s_reports():
    report = {"ClusterName": "lab", "Resources": [{"Kind": "Deployment", "Namespace": "shop", "Name": "cart", "Results": [
        {"Target": "Deployment/cart", "Misconfigurations": [
            {"ID": "KSV001", "Title": "Can elevate privileges", "Severity": "MEDIUM", "Message": "m", "Status": "FAIL"},
            {"ID": "KSV002", "Title": "ok", "Severity": "LOW", "Status": "PASS"}]}]}]}
    r = trivy.parse(report)
    assert [f.vuln_id for f in r.findings] == ["KSV001"]
    assert r.findings[0].kind == "misconfiguration" and r.findings[0].target == "Deployment/shop/cart"
    assert r.target == "k8s:lab"


# ------------------------------------------------------------------ grype (real report)
def test_grype_real_report():
    r = grype.parse(load("grype-dir.json"))
    assert r.scanner == "grype" and r.target == "/src/web" and len(r.findings) == 8
    assert {f.severity for f in r.findings} == {"critical", "high", "medium", "low"}
    f = r.findings[0]
    assert f.vuln_id and f.component and f.version
    assert any(x.fixed_version for x in r.findings), "fix versions are carried over"


def test_grype_errors_and_severity_normalisation():
    with pytest.raises(ReportError):
        grype.parse({"matches": [], "source": {}})
    with pytest.raises(ReportError):
        grype.parse({"x": 1})
    r = grype.parse({"matches": [{"vulnerability": {"id": "CVE-1", "severity": "Negligible"}, "artifact": {"name": "a", "version": "1"}}]}, target="t")
    assert r.findings[0].severity == "info"
    r = grype.parse({"matches": [{"vulnerability": {"id": "CVE-2", "severity": "wat"}, "artifact": {}}], "source": {"target": {"userInput": "alpine:3"}}})
    assert r.target == "alpine:3" and r.findings[0].severity == "info"


# ------------------------------------------------------------------ cyclonedx
def test_cyclonedx_sbom_and_vex():
    r = cyclonedx.parse(load("cyclonedx-small.json"))
    assert r.target == "kubesearch-ai@0.1.0"
    sbom = [f for f in r.findings if f.kind == "sbom"]
    assert len(sbom) == 1 and sbom[0].data["components"] == 4 and sbom[0].data["spec_version"] == "1.7"
    vulns = {f.vuln_id: f for f in r.findings if f.kind == "vulnerability"}
    assert vulns["CVE-2099-0001"].status == "open" and vulns["CVE-2099-0001"].severity == "high"
    assert vulns["CVE-2099-0002"].status == "accepted", "a VEX not_affected statement is honoured"
    assert vulns["CVE-2099-0002"].severity == "critical"
    assert vulns["CVE-2099-0001"].component == "Ollama", "the affected component is looked up by bom-ref"


def test_cyclonedx_rejects_other_formats_and_old_specs():
    with pytest.raises(ReportError):
        cyclonedx.parse({"bomFormat": "SPDX"})
    with pytest.raises(ReportError, match="specVersion"):
        cyclonedx.parse({"bomFormat": "CycloneDX", "specVersion": "1.2", "metadata": {"component": {"name": "x"}}})
    with pytest.raises(ReportError, match="metadata.component"):
        cyclonedx.parse({"bomFormat": "CycloneDX", "specVersion": "1.6"})


def test_cyclonedx_coverage_counts():
    bom = load("cyclonedx-small.json")
    cov = cyclonedx.coverage(bom)
    assert cov["components"] == 4 and cov["with_identifier"] == 4 and cov["with_version"] == 4
    assert cov["signed"] is False


# ------------------------------------------------------------------ cosign
def test_cosign_verify_output_means_verified():
    r = cosign.parse(load("cosign-verify.json"))
    assert r.target.startswith("registry.example/shop/checkout@sha256:1111")
    assert r.findings[0].severity == "info" and r.findings[0].data["verified"] is True
    assert r.alerts == []


def test_cosign_failure_envelope_raises_an_alert():
    r = cosign.parse({"image": "registry.example/shop/cart:2", "verified": False, "error": "no matching signatures"})
    assert r.findings[0].severity == "high" and "FAILED" in r.findings[0].title
    assert len(r.alerts) == 1 and r.alerts[0].severity == "high" and r.alerts[0].source == "cosign"
    assert r.alerts[0].fingerprint == "cosign:unsigned:registry.example/shop/cart:2"


def test_cosign_bad_input():
    for bad in ({}, [], [{"x": 1}], "text", {"image": ""}):
        with pytest.raises(ReportError):
            cosign.parse(bad)


# ------------------------------------------------------------------ k8sgpt (shape confirmed against a real run)
def test_k8sgpt_results_become_findings_and_alerts():
    r = k8sgpt.parse(load("k8sgpt.json"))
    assert len(r.findings) == 4 and r.meta["problems"] == 4
    sev = {f.component: f.severity for f in r.findings}
    assert sev["Pod/shop/checkout-7d9f8b6c4-x2k9p"] == "high"
    assert sev["Security/ServiceAccount/shop/default"] == "medium"
    assert sev["Service/shop/payments"] == "medium"
    titles = {a.title.split(":")[0] for a in r.alerts}
    assert titles == {"Pod shop/checkout-7d9f8b6c4-x2k9p", "Pod shop/cart-5c7d6f9b8-q4w2e"}
    a = next(a for a in r.alerts if "checkout" in a.title)
    assert a.namespace == "shop" and a.workload == "Deployment/checkout" and a.source == "k8sgpt"


def test_k8sgpt_alert_fingerprints_are_stable():
    a = k8sgpt.parse(load("k8sgpt.json")).alerts
    b = k8sgpt.parse(load("k8sgpt.json")).alerts
    assert [x.fingerprint for x in a] == [x.fingerprint for x in b]


def test_k8sgpt_empty_and_invalid():
    assert k8sgpt.parse({"status": "OK", "problems": 0, "results": None}).findings == []
    with pytest.raises(ReportError):
        k8sgpt.parse({"hello": "world"})


# ------------------------------------------------------------------ dispatch and text hygiene
def test_dispatch():
    assert parse_report("trivy", load("trivy-fs.json")).scanner == "trivy"
    with pytest.raises(ReportError, match="unknown report type"):
        parse_report("nessus", {})


def test_fingerprints_distinguish_findings_and_are_stable():
    r = trivy.parse(load("trivy-fs.json"))
    fps = [f.fingerprint for f in r.findings]
    assert len(set(fps)) == len(fps)
    assert fps == [f.fingerprint for f in trivy.parse(load("trivy-fs.json")).findings]


def test_untrusted_text_is_cleaned():
    assert clean("ok\x1b[31mred\x1b[0m text") == "okred text"
    assert clean("a\x00b\x07c\x7fd") == "abcd"
    assert clean("evil‮txt.exe") == "eviltxt.exe"
    assert clean("keep\ttabs\nand newlines") == "keep\ttabs\nand newlines"
    assert clean("x" * 50, limit=10) == "x" * 9 + "…"
    assert clean(None) == ""
    assert clean("\x1b]0;owned title\x07rest") == "rest", "OSC sequences are stripped"


def test_scanner_text_with_escape_sequences_is_cleaned_in_findings():
    r = grype.parse({"matches": [{"vulnerability": {"id": "CVE-9", "severity": "High", "description": "\x1b[2Jboom"}, "artifact": {"name": "a\x1b[31m", "version": "1"}}]}, target="t")
    assert r.findings[0].title == "boom" and r.findings[0].component == "a"
