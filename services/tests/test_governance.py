"""Clusters, the OWASP CVE Lite parser, risk acceptance and tool-version tracking."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
from types import SimpleNamespace

import pytest

from kubesearch.update_notes import note_for
from kubesearch import governance, repo, tools
from kubesearch.config import Settings
from kubesearch.ingest import ReportError, parse_report
from kubesearch.security import Identity

ALICE = Identity("alice", "admin", "-", "session")
BOB = Identity("bob", "admin", "-", "session")
SETTINGS = Settings(cluster_name="microk8s")


def _trivy(vulns: list[tuple[str, str, str | None]], artifact: str = "registry/app:1") -> dict:
    return {"ArtifactName": artifact, "ArtifactType": "container_image", "Results": [{"Target": artifact, "Class": "os-pkgs", "Vulnerabilities": [
        {"VulnerabilityID": vid, "PkgName": "libssl3", "InstalledVersion": "3.0.1", "FixedVersion": fixed, "Severity": sev, "Title": vid} for vid, sev, fixed in vulns]}]}


def _ingest(db, report: dict, cluster: str | None = "microk8s", kind: str = "trivy") -> None:
    parsed = parse_report(kind, report)
    parsed.cluster = cluster
    repo.upsert_report(db, parsed, "test")


def _ingest_open(db, report: dict, cluster: str | None = "microk8s") -> None:
    """Ingest, then reopen what was auto-accepted: the approval workflow needs open findings without a fix."""
    _ingest(db, report, cluster)
    db.execute("UPDATE findings SET status='open', data = data - 'auto_accepted' WHERE data ? 'auto_accepted'")
    db.commit()


def _fp(db, vuln: str) -> str:
    return db.execute("SELECT fingerprint FROM findings WHERE vuln_id=%s", (vuln,)).fetchone()["fingerprint"]


# ---------------------------------------------------------------- OWASP CVE Lite parser
OWASP = {"tool": "owasp-cve-lite", "version": "1.0.0", "summary": {"status": "FAILING"}, "findings": [
    {"id": "GHSA-aaaa", "cve": "CVE-2026-1", "package": "qs", "installed": "6.0.0", "ecosystem": "npm", "severity": "HIGH", "status": "unmitigated", "source": "web/package-lock.json", "fixed_version": "6.16.1"},
    {"id": "GHSA-bbbb", "cve": "CVE-2026-2", "package": "deepmerge", "installed": "4.3.1", "ecosystem": "npm", "severity": "LOW", "status": "mitigated", "waiver_reason": "Dev-only build tool", "source": "docs-site"},
]}


def test_owasp_cve_lite_report_is_parsed_and_waivers_become_accepted() -> None:
    p = parse_report("owasp-cve-lite", OWASP)
    assert p.tool_version == "1.0.0" and p.scanner == "owasp-cve-lite"
    open_, waived = p.findings
    assert (open_.status, open_.severity, open_.fixed_version) == ("open", "high", "6.16.1")
    assert (waived.status, waived.data["waiver_reason"]) == ("accepted", "Dev-only build tool")


@pytest.mark.parametrize("bad", [{"tool": "trivy", "findings": []}, {"tool": "owasp-cve-lite"}, []])
def test_owasp_cve_lite_rejects_other_documents(bad) -> None:
    with pytest.raises(ReportError):
        parse_report("owasp-cve-lite", bad)


def test_ingesting_an_owasp_report_records_the_tool_version(db) -> None:
    _ingest(db, OWASP, kind="owasp-cve-lite")
    assert db.execute("SELECT version, source FROM tool_versions WHERE tool='owasp-cve-lite'").fetchone() == {"version": "1.0.0", "source": "report"}


# ---------------------------------------------------------------- clusters
def test_trivy_counts_are_split_by_cluster_and_severity(db) -> None:
    _ingest(db, _trivy([("CVE-1", "CRITICAL", "3.0.2"), ("CVE-2", "HIGH", None), ("CVE-3", "MEDIUM", "3.0.2"), ("CVE-4", "LOW", None)]), cluster="microk8s")
    _ingest(db, _trivy([("CVE-1", "CRITICAL", "3.0.2")]), cluster="edge")  # same image, other cluster: separate rows
    s = repo.trivy_by_cluster(db)
    by = {c["cluster"]: c for c in s["clusters"]}
    assert (by["microk8s"]["critical"], by["microk8s"]["high"], by["microk8s"]["medium"], by["microk8s"]["low"]) == (1, 0, 1, 0)
    assert by["microk8s"]["accepted"] == 2, "the two with no fix are accepted automatically"
    # of the critical and high ones, only CVE-1 has a fix, and its image is third-party: the fix waits on an upstream release
    assert (by["microk8s"]["fixable"], by["microk8s"]["deferred"]) == (0, 1)
    assert by["edge"]["critical"] == 1
    assert s["totals"]["critical"] == 2


def test_distinct_cves_and_images_are_counted_apart_from_findings(db) -> None:
    # One CVE in two images is two findings, one CVE, and two affected images.
    _ingest(db, _trivy([("CVE-1", "CRITICAL", "3.0.2"), ("CVE-2", "HIGH", None)], artifact="img-a:1"), cluster="microk8s")
    _ingest(db, _trivy([("CVE-1", "CRITICAL", "3.0.2")], artifact="img-b:1"), cluster="microk8s")
    t = repo.trivy_by_cluster(db)["totals"]
    assert (t["critical"], t["high"], t["accepted"]) == (2, 0, 1)  # findings; the unfixed one is accepted
    assert (t["cves"], t["fixable_cves"], t["deferred_cves"], t["images"]) == (1, 0, 1, 2)  # third-party images: the one fix is deferred
    c = repo.trivy_by_cluster(db)["clusters"][0]
    assert (c["cves"], c["fixable_cves"], c["deferred_cves"], c["images"]) == (1, 0, 1, 2) and c["last_scan"] is not None


def test_a_cve_open_in_two_clusters_is_one_cve_in_the_totals(db) -> None:
    _ingest(db, _trivy([("CVE-1", "CRITICAL", "3.0.2")]), cluster="microk8s")
    _ingest(db, _trivy([("CVE-1", "CRITICAL", "3.0.2")]), cluster="edge")
    s = repo.trivy_by_cluster(db)
    assert [c["cves"] for c in s["clusters"]] == [1, 1] and s["totals"]["cves"] == 1
    assert repo.trivy_by_cluster(db, only="edge")["totals"]["cves"] == 1


def test_rows_stored_before_clusters_existed_are_reported_under_the_configured_cluster(db, monkeypatch) -> None:
    monkeypatch.setenv("KUBESEARCH_CLUSTER_NAME", "microk8s")
    from kubesearch import config
    config.get_settings.cache_clear()
    _ingest(db, _trivy([("CVE-1", "HIGH", "9.9")]), cluster=None)
    assert db.execute("SELECT cluster FROM findings").fetchone()["cluster"] is None
    assert [c["cluster"] for c in repo.trivy_by_cluster(db)["clusters"]] == ["microk8s"]
    assert repo.list_findings(db, cluster="microk8s")["total"] == 1


def test_the_non_patchable_filter_returns_only_findings_without_a_fix(db) -> None:
    _ingest(db, _trivy([("CVE-1", "HIGH", "1.2"), ("CVE-2", "HIGH", None)]))
    assert [f["vuln_id"] for f in repo.list_findings(db, fixable=False)["items"]] == ["CVE-2"]
    assert [f["vuln_id"] for f in repo.list_findings(db, fixable=True)["items"]] == []  # third-party image: deferred, not fixable now
    assert [f["vuln_id"] for f in repo.list_findings(db, deferred=True)["items"]] == ["CVE-1"]


# ---------------------------------------------------------------- risk acceptance
def _request(db, vuln="CVE-2", days=30, reason="No fixed release; not reachable", unusable=None, who=ALICE):
    return governance.request_risk_acceptance(db, _fp(db, vuln), reason, days, unusable, who, SETTINGS)


def test_a_finding_without_a_fix_can_be_accepted_by_someone_else_and_counts_move(db) -> None:
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)]))
    req = _request(db)
    assert req["status"] == "pending" and req["payload"]["finding"]["vuln_id"] == "CVE-2"
    done = governance.decide(db, req["id"], True, BOB, "reviewed with the owner")
    assert done["status"] == "approved" and done["valid_until"] > datetime.now(timezone.utc) + timedelta(days=29)
    assert db.execute("SELECT status FROM findings").fetchone()["status"] == "accepted"
    t = repo.trivy_by_cluster(db)["totals"]
    assert (t["high"], t["accepted"]) == (0, 1)  # moved out of the open count, still visible as accepted


def test_the_requester_cannot_decide_their_own_request(db) -> None:
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)]))
    req = _request(db)
    with pytest.raises(repo.Forbidden):
        governance.decide(db, req["id"], True, ALICE, "self approval")
    for weak in (Identity("bob", "admin", "read", "token"), Identity("bob", "admin", "ingest", "token")):
        with pytest.raises(repo.Forbidden):
            governance.decide(db, req["id"], True, weak, "no approve scope")
    assert db.execute("SELECT status FROM findings").fetchone()["status"] == "open"


def test_self_approval_is_off_unless_enabled_and_then_needs_a_long_reason_and_is_audited(db) -> None:
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)]))
    req = _request(db)
    with pytest.raises(repo.Forbidden):
        governance.decide(db, req["id"], True, ALICE, "a long enough reason for self approval", allow_self=False)
    with pytest.raises(repo.Conflict):
        governance.decide(db, req["id"], True, ALICE, "too short", allow_self=True)
    done = governance.decide(db, req["id"], True, ALICE, "single operator: reviewed the image list and the 30 day term", allow_self=True)
    assert done["status"] == "approved"
    assert db.execute("SELECT status FROM findings").fetchone()["status"] == "accepted"
    detail = db.execute("SELECT detail FROM audit_log WHERE action='risk_acceptance.approve'").fetchone()["detail"]
    assert detail["self_approved"] is True


def test_the_waiver_length_is_capped(db) -> None:
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)]))
    for days in (0, 91):
        with pytest.raises(repo.Conflict):
            _request(db, days=days)
    assert _request(db, days=90)["payload"]["days"] == 90


def test_a_finding_that_has_a_fix_needs_an_explanation(db) -> None:
    _ingest_open(db, _trivy([("CVE-1", "HIGH", "3.0.2")]))
    with pytest.raises(repo.Conflict, match="fix exists"):
        _request(db, vuln="CVE-1")
    with pytest.raises(repo.Conflict, match="fix exists"):
        _request(db, vuln="CVE-1", unusable="too short")
    ok = _request(db, vuln="CVE-1", unusable="The fixed release needs a major CNI upgrade we cannot schedule")
    assert ok["payload"]["has_fix"] is True


def test_a_short_reason_and_a_second_request_are_refused(db) -> None:
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)]))
    with pytest.raises(repo.Conflict):
        _request(db, reason="no")
    _request(db)
    with pytest.raises(repo.Conflict, match="already"):
        _request(db)


def test_an_accepted_finding_reopens_when_the_waiver_ends(db) -> None:
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)]))
    req = governance.decide(db, _request(db)["id"], True, BOB, "reviewed ok for now")
    db.execute("UPDATE governance_requests SET valid_until = now() - interval '1 minute' WHERE id=%s", (req["id"],))
    governance._expire(db)
    assert db.execute("SELECT status FROM findings").fetchone()["status"] == "open"
    assert governance.get_request(db, req["id"])["status"] == "expired"
    assert repo.trivy_by_cluster(db)["totals"]["high"] == 1


def test_revoking_reopens_the_finding_and_needs_a_reason(db) -> None:
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)]))
    req = governance.decide(db, _request(db)["id"], True, BOB, "reviewed ok for now")
    with pytest.raises(repo.Conflict):
        governance.revoke(db, req["id"], BOB, "")
    assert governance.revoke(db, req["id"], BOB, "owner changed their mind")["status"] == "revoked"
    assert db.execute("SELECT status FROM findings").fetchone()["status"] == "open"


def test_approving_after_the_finding_was_fixed_is_refused(db) -> None:
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None), ("CVE-9", "LOW", None)]))
    req = _request(db)
    _ingest_open(db, _trivy([("CVE-9", "LOW", None)]))  # CVE-2 disappeared from the next report: resolved
    with pytest.raises(repo.Conflict, match="no longer open"):
        governance.decide(db, req["id"], True, BOB, "reviewed ok")


def test_a_reingest_keeps_an_accepted_finding_accepted(db) -> None:
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)]))
    governance.decide(db, _request(db)["id"], True, BOB, "reviewed ok")
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)]))
    assert db.execute("SELECT status FROM findings").fetchone()["status"] == "accepted"


def test_every_decision_is_audited(db) -> None:
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)]))
    governance.decide(db, _request(db)["id"], True, BOB, "reviewed ok")
    actions = [r["action"] for r in db.execute("SELECT action FROM audit_log WHERE subject_type='governance' ORDER BY id")]
    assert actions == ["risk_acceptance.request", "risk_acceptance.approve"]


# ---------------------------------------------------------------- tools
@pytest.mark.parametrize("installed,latest,want", [
    ("2.6.5", "v3.1.4", "major_upgrade"), ("0.75.0", "v0.76.2", "update"), ("v0.4.41", "v0.4.41", "current"),
    ("0.40.2", "v0.40.16", "update"), (None, "v1.0.0", "unknown"), ("1.0.0", None, "unknown"), ("5.1.4", "v5.2.0", "update"),
])
def test_version_comparison(installed, latest, want) -> None:
    assert tools.compare(installed, latest) == want


def _github(versions: dict[str, str]) -> httpx.Client:
    """github.com/{repo}/releases/latest answers with a redirect to the newest release's tag page."""
    def handler(req: httpx.Request) -> httpx.Response:
        repo_name = req.url.path.removesuffix("/releases/latest").lstrip("/")
        if repo_name in versions:
            return httpx.Response(302, headers={"location": f"https://github.com/{repo_name}/releases/tag/{versions[repo_name]}"})
        return httpx.Response(500, text="boom")
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def test_latest_versions_are_cached_and_a_failed_lookup_is_recorded(db) -> None:
    tools.set_reported_version(db, "trivy", "0.75.0")
    tools.set_reported_version(db, "cosign", "2.6.5")
    with _github({"aquasecurity/trivy": "v0.76.2", "sigstore/cosign": "v3.1.4"}) as c:
        tools.check_latest(db, c)
    by = {t["id"]: t for t in tools.list_tools(db)}
    assert (by["trivy"]["status"], by["trivy"]["latest"]) == ("update", "v0.76.2")
    assert by["cosign"]["status"] == "major_upgrade"
    assert by["ollama"]["status"] == "unknown" and "HTTPStatusError" in by["ollama"]["check_error"]  # no version known, lookup failed: said so
    assert by["owasp-cve-lite"]["status"] == "unknown"  # it now has an upstream repo; no installed version has been reported
    calls = []
    with httpx.Client(transport=httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(500))) as c:
        tools.check_latest(db, c)  # fresh cache: no calls
    assert calls == []


def test_an_upgrade_is_built_by_the_server_and_reported_without_an_approval(db) -> None:
    tools.set_reported_version(db, "cosign", "2.6.5")
    with _github({"sigstore/cosign": "v3.1.4"}) as c:
        tools.check_latest(db, c)
    row = next(t for t in tools.list_tools(db) if t["id"] == "cosign")
    payload = tools.upgrade_payload(row)
    assert payload["major"] is True and payload["from"] == "2.6.5" and payload["to"] == "v3.1.4" and "aibom sign" in payload["instructions"]
    req = governance.request_tool_upgrade(db, "cosign", payload, "security fixes", ALICE, SETTINGS)
    # ADR-059: the record is decided by policy when it is made. Nobody approves it, and it is not left pending.
    assert req["status"] == "approved" and req["decided_by"] == "policy:no-approval" and req["decision_reason"].startswith("ADR-059")
    assert next(t for t in tools.list_tools(db) if t["id"] == "cosign")["upgrade_request"] is None
    with pytest.raises(repo.Conflict, match="already reported"):
        governance.request_tool_upgrade(db, "cosign", payload, "again", ALICE, SETTINGS)
    with pytest.raises(repo.Conflict, match="already approved"):
        governance.decide(db, req["id"], True, BOB, "schedule it")
    assert db.execute("SELECT count(*) AS n FROM audit_log WHERE action='tool_upgrade.report'").fetchone()["n"] == 1


def test_a_repository_waiver_follows_the_waiver_file_and_does_not_stick(db) -> None:
    _ingest(db, OWASP, kind="owasp-cve-lite")
    assert db.execute("SELECT status FROM findings WHERE vuln_id='CVE-2026-2'").fetchone()["status"] == "accepted"
    unwaived = {**OWASP, "findings": [{**OWASP["findings"][0]}, {**OWASP["findings"][1], "status": "unmitigated"}]}
    _ingest(db, unwaived, kind="owasp-cve-lite")  # the waiver was removed from the repository
    assert db.execute("SELECT status FROM findings WHERE vuln_id='CVE-2026-2'").fetchone()["status"] == "open"
    _ingest(db, OWASP, kind="owasp-cve-lite")
    _ingest(db, {**OWASP, "findings": [OWASP["findings"][0]]}, kind="owasp-cve-lite")  # the entry is gone entirely
    assert db.execute("SELECT status FROM findings WHERE vuln_id='CVE-2026-2'").fetchone()["status"] == "resolved"


def test_only_trivy_findings_can_be_risk_accepted(db) -> None:
    _ingest(db, OWASP, kind="owasp-cve-lite")
    fp = _fp(db, "CVE-2026-1")
    with pytest.raises(repo.Conflict, match="Trivy"):
        governance.request_risk_acceptance(db, fp, "no fixed release exists here", 30, "a fix exists but cannot be used because of the pinned base", ALICE, SETTINGS)


def test_a_rate_limited_or_failed_lookup_keeps_the_last_known_release(db) -> None:
    tools.set_reported_version(db, "trivy", "0.75.0")
    with _github({"aquasecurity/trivy": "v0.76.2"}) as c:
        tools.check_latest(db, c)
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(403, text="rate limit exceeded")), follow_redirects=False) as c:
        tools.check_latest(db, c, force=True)
    row = next(t for t in tools.list_tools(db) if t["id"] == "trivy")
    assert row["latest"] == "v0.76.2" and row["status"] == "update", "the last good answer survives"
    assert "HTTPStatusError" in row["check_error"], "and the failure is still reported"
    assert row["latest_url"].endswith("/releases/tag/v0.76.2")


# ---------------------------------------------------------------- bulk risk acceptance (grouped by cluster and package)
def _two_packages(db) -> None:
    rep = _trivy([("CVE-10", "HIGH", None), ("CVE-11", "LOW", None), ("CVE-12", "HIGH", "3.0.9")])
    rep["Results"][0]["Vulnerabilities"].append({"VulnerabilityID": "CVE-20", "PkgName": "zlib", "InstalledVersion": "1.2", "Severity": "MEDIUM", "Title": "z"})
    _ingest_open(db, rep)


def test_a_bulk_request_groups_unpatchable_findings_and_leaves_fixable_ones(db) -> None:
    _two_packages(db)
    out = governance.request_bulk_risk_acceptance(db, "No fixed release exists; reviewed", 30, ALICE, SETTINGS)
    assert (out["created"], out["findings"]) == (2, 3)  # libssl3 (CVE-10, CVE-11) and zlib (CVE-20); CVE-12 has a fix
    req = governance.get_request(db, out["ids"][0])
    assert req["payload"]["group"]["count"] in (1, 2) and req["status"] == "pending"
    assert db.execute("SELECT count(*) AS n FROM findings WHERE status='accepted'").fetchone()["n"] == 0  # nothing moves before a decision


def test_approving_a_group_accepts_all_its_findings_and_revoking_reopens_them(db) -> None:
    _two_packages(db)
    out = governance.request_bulk_risk_acceptance(db, "No fixed release exists; reviewed", 30, ALICE, SETTINGS, components=["libssl3"])
    assert (out["created"], out["findings"]) == (1, 2)
    with pytest.raises(Exception):
        governance.decide(db, out["ids"][0], True, ALICE, "self approval")
    governance.decide(db, out["ids"][0], True, BOB, "reviewed with the owner")
    assert db.execute("SELECT count(*) AS n FROM findings WHERE status='accepted'").fetchone()["n"] == 2
    assert db.execute("SELECT status FROM findings WHERE vuln_id='CVE-12'").fetchone()["status"] == "open"
    governance.revoke(db, out["ids"][0], BOB, "no longer valid")
    assert db.execute("SELECT count(*) AS n FROM findings WHERE status='accepted'").fetchone()["n"] == 0


def test_a_bulk_request_is_not_repeated_while_one_is_pending(db) -> None:
    _two_packages(db)
    governance.request_bulk_risk_acceptance(db, "No fixed release exists; reviewed", 30, ALICE, SETTINGS)
    again = governance.request_bulk_risk_acceptance(db, "No fixed release exists; reviewed", 30, ALICE, SETTINGS)
    assert again["created"] == 0


def test_fixable_findings_need_named_packages_and_a_real_reason(db) -> None:
    _two_packages(db)
    with pytest.raises(governance.Conflict):  # a reason but no packages: refuse to cover everything
        governance.request_bulk_risk_acceptance(db, "Upgrade breaks MicroK8s", 30, ALICE, SETTINGS, fix_unusable_reason="Upgrading libssl3 breaks the MicroK8s kubelet")
    with pytest.raises(governance.Conflict):
        governance.request_bulk_risk_acceptance(db, "Upgrade breaks MicroK8s", 30, ALICE, SETTINGS, components=["libssl3"], fix_unusable_reason="too short")
    out = governance.request_bulk_risk_acceptance(db, "Upgrade breaks MicroK8s", 30, ALICE, SETTINGS, components=["libssl3"],
                                                  fix_unusable_reason="Upgrading libssl3 breaks the MicroK8s kubelet")
    assert out["findings"] == 3  # the two unpatchable ones and CVE-12, which has a fix


# ---------------------------------------------------------------- what the Integrations page shows for each tool
def test_alert_channels_appear_as_tools_only_when_configured() -> None:
    assert not {"keep", "mattermost"} & tools.enabled_tools(Settings())
    on = tools.enabled_tools(Settings(keep_url="http://keep.example:8080", keep_api_key="k", mattermost_webhook_url="https://chat.example/hooks/abc"))
    assert {"keep", "mattermost", "trivy", "owasp-cve-lite"} <= on


def test_fluent_bit_version_is_read_from_its_label_and_a_failure_is_unknown() -> None:
    class Kube:
        def workload_label(self, kind, ns, name, label): return "5.2.0"
    class Broken:
        def workload_label(self, *a): raise RuntimeError("no cluster")
    assert tools._detect_fluent_bit(Kube()) == "5.2.0"
    assert tools._detect_fluent_bit(Broken()) is None and tools._detect_fluent_bit(None) is None


def test_the_scanner_count_for_a_cluster_ignores_resolved_findings_and_other_clusters(db) -> None:
    _ingest_open(db, _trivy([("CVE-1", "HIGH", None), ("CVE-2", "LOW", "1.2")]))
    _ingest_open(db, _trivy([("CVE-9", "HIGH", None)], artifact="registry/other:1"), cluster="elsewhere")
    assert repo.trivy_by_cluster(db, only="microk8s")["totals"]["total"] == 2
    assert repo.trivy_by_cluster(db)["totals"]["total"] == 3


def test_cve_lite_cli_json_is_parsed_one_finding_per_advisory() -> None:
    doc = {"projectPath": "web", "source": "package-lock", "status": "ok", "packageCount": 840, "findings": [
        {"package": "happy-dom", "version": "6.0.4", "severity": "critical", "dev": True, "relationship": "direct", "firstFixedVersion": "21.0.0",
         "validatedFirstFixedVersion": "21.0.4", "recommendedAction": "Upgrade happy-dom to 21.0.4+", "runnableFixCommand": "npm install -D happy-dom@21.0.4",
         "cves": ["CVE-2025-61927"], "vulnerabilities": [
             {"id": "GHSA-37j7-fg3j-429f", "aliases": ["CVE-2025-61927"], "summary": "VM Context Escape", "severity": "critical"},
             {"id": "GHSA-xxxx", "aliases": [], "summary": "No CVE yet", "severity": "high"}]}]}
    p = parse_report("owasp-cve-lite", doc)
    assert [(f.vuln_id, f.severity, f.fixed_version) for f in p.findings] == [("CVE-2025-61927", "critical", "21.0.4"), ("GHSA-xxxx", "high", "21.0.4")]
    assert p.target == "web" and p.findings[0].data["dev_dependency"] is True and p.findings[0].status == "open"


# ---------------------------------------------------------------- vulnerability trend and inventory
def test_the_trend_counts_each_vulnerability_from_first_seen_until_it_resolves(db) -> None:
    _ingest_open(db, _trivy([("CVE-1", "HIGH", None), ("CVE-2", "LOW", "1.2")]))
    db.execute("UPDATE findings SET first_seen = now() - interval '5 days'")
    db.execute("UPDATE findings SET status='resolved', resolved_at = now() - interval '2 days' WHERE vuln_id='CVE-2'")
    t = repo.vulnerability_trend(db, days=7, cluster="microk8s")
    by = {p["date"]: p for p in t["points"]}
    assert len(t["points"]) == 7
    days = sorted(by)
    assert by[days[0]]["total"] == 0                         # before either was seen
    assert (by[days[2]]["high"], by[days[2]]["low"]) == (1, 1)  # both open
    assert (t["current"]["high"], t["current"]["low"]) == (1, 0)  # CVE-2 resolved
    assert t["change"]["total"] == 1


def test_the_inventory_lists_scanned_images_with_open_counts_and_signature_state(db) -> None:
    _ingest_open(db, _trivy([("CVE-1", "CRITICAL", "9.9"), ("CVE-2", "LOW", None)], artifact="registry/app:1"))
    inv = repo.inventory(db)
    (img,) = inv["items"]
    assert (img["target"], img["critical"], img["low"], img["fixable"], img["signed"], img["sbom"]) == ("registry/app:1", 1, 1, 0, None, False)
    assert img["deferred"] == 1
    assert inv["totals"]["images"] == 1


def test_the_inventory_places_running_images_and_lists_unscanned_ones_without_counts(db, monkeypatch) -> None:
    monkeypatch.setattr(repo, "get_settings", lambda: SimpleNamespace(cluster_name="microk8s"))
    report = _trivy([("CVE-1", "HIGH", "9.9")], artifact="registry:5000/team/app:1.2")
    report["Metadata"] = {"OS": {"Family": "alpine", "Name": "3.22"}}
    _ingest(db, report)
    running = [{"namespace": "shop", "resource": "Deployment/web", "component": "web", "image": "registry:5000/team/app:1.2"},
               {"namespace": "radar", "resource": "Deployment/radar", "component": "radar", "image": "ghcr.io/skyhook-io/radar:1.20.2@sha256:abc"}]
    by = {i["repository"]: i for i in repo.inventory(db, running)["items"]}
    app, radar = by["registry:5000/team/app"], by["ghcr.io/skyhook-io/radar"]
    assert (app["tag"], app["os"], app["namespaces"], app["resources"], app["components"], app["high"]) == ("1.2", "alpine 3.22", ["shop"], ["Deployment/web"], ["web"], 1)
    assert (radar["tag"], radar["high"], radar["os"], radar["note"]["latest"]) == ("1.20.2", None, None, "1.23.1")


@pytest.mark.parametrize("image,latest", [("ghcr.io/fluxcd/helm-controller:v1.7.1", "1.7.2"), ("ghcr.io/fluxcd/helm-controller:v1.7.10", None),
                                          ("fluent/fluent-bit@sha256:8db4e4fc1009fd6d", "5.2.1"), ("fluent/fluent-bit@sha256:0000", None)])
def test_an_update_note_matches_only_the_image_it_was_written_for(image: str, latest: str | None) -> None:
    assert (note_for(image) or {}).get("latest") == latest


# ---------------------------------------------------------------- retiring an image that no longer runs
def test_retiring_an_image_closes_its_findings_and_is_audited(db) -> None:
    _ingest_open(db, _trivy([("CVE-1", "HIGH", None)], artifact="registry/old:1"))
    _ingest_open(db, _trivy([("CVE-2", "HIGH", None)], artifact="registry/new:2"))
    out = governance.retire_target(db, "registry/old:1", "Replaced by registry/new:2 on 2026-11-15", ALICE, default_cluster="microk8s")
    assert out == {"target": "registry/old:1", "retired": 1}
    st = {r["vuln_id"]: r["status"] for r in db.execute("SELECT vuln_id, status FROM findings").fetchall()}
    assert st == {"CVE-1": "resolved", "CVE-2": "open"}
    assert repo.trivy_by_cluster(db)["totals"]["high"] == 1
    assert db.execute("SELECT count(*) AS n FROM audit_log WHERE action='inventory.retire'").fetchone()["n"] == 1


def test_retiring_without_a_cluster_leaves_the_same_image_on_other_clusters_open(db) -> None:
    _ingest_open(db, _trivy([("CVE-1", "HIGH", None)], artifact="registry/shared:1"), cluster="microk8s")
    _ingest_open(db, _trivy([("CVE-1", "HIGH", None)], artifact="registry/shared:1"), cluster="other")
    out = governance.retire_target(db, "registry/shared:1", "Replaced on the default cluster only", ALICE, default_cluster="microk8s")
    assert out["retired"] == 1
    st = {r["cluster"]: r["status"] for r in db.execute("SELECT cluster, status FROM findings").fetchall()}
    assert st == {"microk8s": "resolved", "other": "open"}


def test_retiring_needs_a_reason_an_approving_credential_and_something_open(db) -> None:
    _ingest_open(db, _trivy([("CVE-1", "HIGH", None)], artifact="registry/old:1"))
    with pytest.raises(governance.Conflict):
        governance.retire_target(db, "registry/old:1", "short", ALICE)
    with pytest.raises(governance.Forbidden):  # a read-scope API token may not retire an image
        governance.retire_target(db, "registry/old:1", "Replaced by a newer image", Identity("tok", "reader", "read", "token"))
    with pytest.raises(governance.NotFound):
        governance.retire_target(db, "registry/never-scanned:1", "Replaced by a newer image", ALICE)


def test_radar_mcp_carries_radars_version_and_k8sgpt_is_gone(db, monkeypatch):
    """The MCP server ships inside Radar, so its version is Radar's image tag; k8sgpt is no longer tracked."""
    kube = SimpleNamespace(workload_images=lambda: [
        {"namespace": "radar", "resource": "Deployment/radar", "component": "radar", "image": "ghcr.io/skyhook-io/radar:1.25.1@sha256:abc"}])
    monkeypatch.setattr(tools, "_detect_ollama", lambda *a: None)
    monkeypatch.setattr(tools, "_detect_fluent_bit", lambda *a: None)
    monkeypatch.setattr(tools, "_detect_flux", lambda *a: None)
    with db.transaction():
        tools.record_detected(db, SETTINGS, None, kube)
    got = {r["tool"]: r["version"] for r in db.execute("SELECT tool, version FROM tool_versions WHERE tool IN ('radar','radar-mcp','k8sgpt')").fetchall()}
    assert got.get("radar") == got.get("radar-mcp") == "1.25.1"
    assert "k8sgpt" not in tools.TOOLS and "radar-mcp" in tools.TOOLS
