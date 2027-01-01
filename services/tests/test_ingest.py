from __future__ import annotations

import json
from pathlib import Path

import pytest

from kubesearch.ingest import ReportError, parse_report
from kubesearch.ingest import cosign, cyclonedx, grype, radar, trivy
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
    assert r.alerts[0].fingerprint == "cosign:unsigned:registry.example/shop/cart|"


def test_cosign_bad_input():
    for bad in ({}, [], [{"x": 1}], "text", {"image": ""}):
        with pytest.raises(ReportError):
            cosign.parse(bad)


# ------------------------------------------------------------------ Radar (GET /api/issues)
def test_radar_issues_become_findings_and_alerts():
    r = radar.parse(load("radar.json"))
    assert len(r.findings) == 4 and r.meta["problems"] == 4 and r.meta["unchecked_sources"] == ["prometheus"]
    sev = {f.component: f.severity for f in r.findings}
    assert sev["Pod/shop/checkout-7d9f8b6c4-x2k9p"] == "critical"
    assert sev["Pod/shop/cart-5c7d6f9b8-q4w2e"] == "high"  # a warning, raised because an image pull is failing
    assert sev["Deployment/shop/payments"] == "medium"
    assert sev["ServiceAccount/shop/default"] == "low"
    assert {a.title.split(":")[0] for a in r.alerts} == {"Pod shop/checkout-7d9f8b6c4-x2k9p", "Pod shop/cart-5c7d6f9b8-q4w2e"}
    a = next(a for a in r.alerts if "checkout" in a.title)
    assert a.namespace == "shop" and a.workload == "checkout" and a.source == "radar" and a.severity == "critical"


def test_radar_alert_fingerprints_are_stable():
    a = radar.parse(load("radar.json")).alerts
    b = radar.parse(load("radar.json")).alerts
    assert [x.fingerprint for x in a] == [x.fingerprint for x in b]


def test_radar_empty_and_invalid():
    assert radar.parse({"issues": [], "total": 0}).findings == []
    assert radar.parse({"issues": None, "total": 0}).findings == []
    for bad in ({"hello": "world"}, {"issues": None}, {"issues": "oops"}, {"issues": {"a": 1}}):
        with pytest.raises(ReportError):
            radar.parse(bad)


def test_radar_marks_a_cut_short_report_incomplete_and_reads_unchecked_sources():
    full = radar.parse(load("radar.json"))
    assert full.meta["complete"] is True
    assert full.meta["unchecked_sources"] == ["prometheus"]
    objects = radar.parse({"issues": [], "total": 0, "unchecked_sources": [{"source": "helm", "reason": "caller_access_denied"}]})
    assert objects.meta["unchecked_sources"] == ["helm: caller_access_denied"]  # Radar sends objects; a permanent helm denial is not incomplete
    assert objects.meta["complete"] is True
    issues = load("radar.json")["issues"]
    assert radar.parse({"issues": issues[:1], "total": 1, "total_matched": 4}).meta["complete"] is False
    assert radar.parse({"issues": issues[:1], "total": 4}).meta["complete"] is False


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


# ------------------------------------------------------------------ cosign grouping and accepted risks
import datetime as _dt

from kubesearch import config as _config


def _unsigned(image: str):
    return cosign.parse({"image": image, "verified": False, "error": "no matching signatures"}).alerts[0]


@pytest.fixture
def accepted(tmp_path, monkeypatch):
    """Point the allowlist at a temp file and pin 'today'."""
    monkeypatch.setattr(cosign, "_today", lambda: _dt.date(2026, 12, 11))

    def write(body: str) -> None:
        p = tmp_path / "accepted.yaml"
        p.write_text(body)
        monkeypatch.setenv("KUBESEARCH_COSIGN_ACCEPTED_PATH", str(p))
        _config.get_settings.cache_clear()

    yield write
    _config.get_settings.cache_clear()


def test_cosign_fingerprint_ignores_tag_and_digest():
    a = _unsigned("registry.example/shop/cart:2")
    b = _unsigned("registry.example/shop/cart:3@sha256:" + "a" * 64)
    c = _unsigned("registry.example/shop/cart@sha256:" + "b" * 64)
    assert a.fingerprint == b.fingerprint == c.fingerprint == "cosign:unsigned:registry.example/shop/cart|"
    assert b.evidence == [{"image": "registry.example/shop/cart:3@sha256:" + "a" * 64, "tag": "3", "digest": "sha256:" + "a" * 64}]
    assert "cart:3" in b.summary and "cart:3" not in b.title


def test_cosign_registry_port_is_not_a_tag():
    assert _unsigned("localhost:5000/cart").fingerprint == "cosign:unsigned:localhost:5000/cart|"
    assert _unsigned("localhost:5000/cart:1.2").fingerprint == "cosign:unsigned:localhost:5000/cart|"
    assert cosign.image_repo("localhost:5000") == "localhost"  # a bare host:port with no path is read as name:tag


def test_allowlisted_repo_is_info(accepted):
    accepted("- {repo: registry.example/shop/*, reason: vendor images, expires: 2027-03-31}\n"
             "- {repo: registry.example/web, reason: legacy, expires: 2027-01-01}\n")
    a = _unsigned("registry.example/shop/cart:2")
    assert a.severity == "info" and a.title.startswith("Accepted risk: ") and "vendor images" in a.summary
    assert _unsigned("registry.example/web:1").severity == "info"
    assert _unsigned("registry.example/webby:1").severity == "high"
    assert _unsigned("registry.example/shopping/cart:1").severity == "high"


def test_expired_exemption_returns_high_and_escalates(accepted, db):
    from kubesearch import repo

    accepted("- {repo: registry.example/shop/cart, reason: ok, expires: 2026-12-31}\n")
    repo.upsert_alert(db, _unsigned("registry.example/shop/cart:2"), "t")
    assert db.execute("SELECT severity FROM alerts").fetchone()["severity"] == "info"
    accepted("- {repo: registry.example/shop/cart, reason: ok, expires: 2026-12-01}\n")  # lapsed
    a = _unsigned("registry.example/shop/cart:2")
    assert a.severity == "high" and not a.title.startswith("Accepted")
    repo.upsert_alert(db, a, "t")
    row = db.execute("SELECT severity, title FROM alerts").fetchone()
    assert row["severity"] == "high" and not row["title"].startswith("Accepted")


def test_allowlist_requires_reason_and_max_expiry(accepted):
    accepted("- {repo: registry.example/a, expires: 2027-01-01}\n")
    with pytest.raises(ReportError, match="reason"):
        _unsigned("registry.example/a:1")
    accepted("- {repo: registry.example/a, reason: x, expires: 2027-12-12}\n")  # 366 days
    with pytest.raises(ReportError, match="365"):
        _unsigned("registry.example/a:1")
    accepted("- {repo: registry.example/a, reason: x, expires: 2027-12-11}\n")  # exactly 365 days
    assert _unsigned("registry.example/a:1").severity == "info"


def test_existing_high_alert_is_lowered_when_allowlisted(accepted, db):
    from kubesearch import repo

    accepted("[]\n")
    repo.upsert_alert(db, _unsigned("registry.example/shop/cart:2"), "t")
    assert db.execute("SELECT severity FROM alerts").fetchone()["severity"] == "high"
    accepted("- {repo: registry.example/shop/cart, reason: ok, expires: 2027-01-01}\n")
    repo.upsert_alert(db, _unsigned("registry.example/shop/cart:3"), "t")
    row = db.execute("SELECT severity, title, count FROM alerts").fetchone()
    assert row["severity"] == "info" and row["title"].startswith("Accepted risk: ") and row["count"] == 2


# ------------------------------------------------------------------ Radar stable fingerprints
def _fp(kind, name, msg, parent=None):
    ns, _, obj = name.partition("/")
    return radar.fingerprint(kind, ns, obj, parent, msg)


def test_radar_fingerprint_stable_across_rollout():
    a = _fp("Pod", "shop/checkout-7d9f8b6c4-x2k9p", "Back-off pulling image for pod=checkout-7d9f8b6c4-x2k9p, 3 restarts")
    b = _fp("Pod", "shop/checkout-5c7d6f9b8-q4w2k", "Back-off pulling image for pod=checkout-5c7d6f9b8-q4w2k, 12 restarts")
    assert a == b and a.startswith("radar:v1:")
    assert a != _fp("Pod", "shop/cart-5c7d6f9b8-q4w2k", "Back-off pulling image for pod=cart-5c7d6f9b8-q4w2k, 3 restarts")
    assert a != _fp("Pod", "other/checkout-7d9f8b6c4-x2k9p", "Back-off pulling image for pod=checkout-7d9f8b6c4-x2k9p, 3 restarts")
    # a pod and its ReplicaSet are the same workload
    assert _fp("ReplicaSet", "shop/checkout-7d9f8b6c4", "x") == _fp("Pod", "shop/checkout-5c7d6f9b8-q4w2k", "x")


def test_statefulset_ordinal_kept():
    assert radar.workload_of("StatefulSet", "db-0") == "db-0"
    assert radar.workload_of("Pod", "db-1") == "db-1"
    assert _fp("Pod", "shop/db-0", "x") != _fp("Pod", "shop/db-1", "x")


def test_cronjob_timestamp_stripped():
    assert radar.workload_of("Job", "backup-28123456") == "backup"
    assert radar.workload_of("Pod", "backup-28123456-x2k9p") == "backup"
    assert _fp("Job", "ops/backup-28123456", "failed") == _fp("Pod", "ops/backup-28199999-x2k9p", "failed")


def test_job_pod_suffix_stripped():
    assert radar.workload_of("Pod", "migrate-x2k9p") == "migrate"
    assert radar.workload_of("Job", "migrate-x2k9p") == "migrate"
    assert radar.workload_of("Pod", "cache") == "cache"
    assert radar.workload_of("ReplicationController", "web-7d9f8b6c4-x2k9p") == "web"
    assert radar.workload_of("Pod", "web-bcdfghjk-x2k9p") == "web-bcdfghjk"  # no digit: not an RS hash, only the pod suffix goes


def test_hash_like_deployment_name_with_parent_object():
    # a Deployment really named "cache-7d9f8b6c4": a caller-supplied parent decides
    assert radar.workload_of("Pod", "cache-7d9f8b6c4-x2k9p-6b5d8c7f9-q4w2k", parent="Deployment/cache-7d9f8b6c4-x2k9p") == "Deployment/cache-7d9f8b6c4-x2k9p"
    assert radar.workload_of("Pod", "checkout-7d9f8b6c4-x2k9p", parent="Deployment/checkout") == "Deployment/checkout"


def test_service_names_not_stripped():
    for kind in ("Service", "PersistentVolumeClaim", "Node", "Ingress"):
        assert radar.workload_of(kind, "web-7d9f8b6c4-x2k9p") == "web-7d9f8b6c4-x2k9p"
        assert radar.workload_of(kind, "backup-28123456") == "backup-28123456"
    assert radar.workload_of("ReplicaSet", "cache") == "cache"
    assert radar.workload_of("Pod", "web-7d9f8b6c4") == "web-7d9f8b6c4"  # a bare RS hash is only stripped for a ReplicaSet


def test_message_with_pod_name_is_normalized():
    m = radar._normalize_message("container=checkout pod=checkout-7d9f8b6c4-x2k9p restarted 15 times", "checkout-7d9f8b6c4-x2k9p")
    assert m == "container=checkout pod=<pod> restarted N times"
    m2 = radar._normalize_message("sibling checkout-7d9f8b6c4-q4w2k also failed", "other")
    assert m2 == "sibling <pod> also failed"
    assert len(radar._normalize_message("x" * 500, "")) == 160
    r = radar.parse(load("radar.json"))
    assert all(a.fingerprint.startswith("radar:v1:") for a in r.alerts)
