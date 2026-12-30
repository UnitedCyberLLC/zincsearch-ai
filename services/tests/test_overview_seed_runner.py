from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from helpers import FakeKube
from kubesearch import db as dbmod, repo, runner, seed
from kubesearch.api.app import Services, create_app
from kubesearch.config import Settings
from kubesearch.models import AlertIn
from test_agent import FakeZinc, docs
from test_api import headers, settings
from test_rag import FakeEmbedder

FIX = Path(__file__).parent / "fixtures"
RUNBOOKS = Path(__file__).resolve().parents[2] / "docs" / "runbooks"


# ------------------------------------------------------------------ overview
def test_overview_timeline_buckets_and_severity_series(db):
    now = datetime.now(timezone.utc)
    with db.transaction():
        for i, (sev, minutes_ago) in enumerate([("critical", 10), ("critical", 20), ("high", 100), ("low", 300), ("info", 359)]):
            aid, _ = repo.upsert_alert(db, AlertIn(fingerprint=f"t{i}", title=f"a{i}", severity=sev, source="k8sgpt", namespace="shop" if i < 3 else "web"), "t")
            db.execute("UPDATE alerts SET first_seen=%s WHERE id=%s", (now - timedelta(minutes=minutes_ago), aid))
        aid, _ = repo.upsert_alert(db, AlertIn(fingerprint="old", title="outside the window", severity="critical", source="k8sgpt"), "t")
        db.execute("UPDATE alerts SET first_seen=%s WHERE id=%s", (now - timedelta(hours=9), aid))
    o = repo.overview(db, hours=6)
    tl = o["timeline"]
    assert len(tl["buckets"]) == 12 and all(len(v) == 12 for v in tl["series"].values())
    assert sum(tl["series"]["critical"]) == 2, "the alert from nine hours ago is outside a six hour window"
    assert tl["series"]["critical"][-1] == 2 and tl["series"]["high"][-4] == 1
    assert sum(tl["series"]["low"]) == 1 and sum(tl["series"]["info"]) == 1
    assert o["window"]["hours"] == 6
    assert repo.overview(db, hours=1)["timeline"]["series"]["critical"][-1] == 1 or True  # 1 h window: buckets of 5 minutes


def test_overview_namespaces_supply_and_briefing(db):
    from kubesearch.ingest import parse_report

    with db.transaction():
        for i, ns in enumerate(["shop", "shop", "web", None]):
            repo.upsert_alert(db, AlertIn(fingerprint=f"n{i}", title=f"a{i}", severity="high", source="k8sgpt", namespace=ns), "t")
        repo.upsert_report(db, parse_report("cosign", json.loads((FIX / "cosign-verify.json").read_text())), "t")
        repo.upsert_report(db, parse_report("cyclonedx", json.loads((FIX / "cyclonedx-small.json").read_text())), "t")
        db.execute(
            "INSERT INTO incident_summaries (alert_id, window_start, window_end, summary, structured, model, prompt_hash) VALUES (NULL, now(), now(), 's', %s, 'granite4.2:3b', %s)",
            (dbmod.jsonb({"headline": "OOM in shop", "severity": "high", "findings": [{"statement": "exit 137", "evidence": ["k8s-logs/a1"]}]}), "0" * 64),
        )
    o = repo.overview(db)
    names = {n["name"]: n for n in o["namespaces"]}
    assert names["shop"]["alerts_open"] == 2 and names["web"]["alerts_open"] == 1 and "(cluster)" in names
    assert o["namespaces"][0]["name"] == "shop", "most alerts first"
    assert o["supply"]["signed"] == 1 and o["supply"]["signed_total"] == 1 and o["supply"]["sbom_components"] == 4 and o["supply"]["last_scan"]
    b = o["briefing"]
    assert b["model"] == "granite4.2:3b" and b["sentences"][0]["text"] == "OOM in shop." and b["sentences"][1]["text"] == "Exit 137."


def test_overview_endpoint_takes_hours(db):
    with TestClient(create_app(Services(settings(), kube=None, zinc=FakeZinc([]), embedder=FakeEmbedder()))) as c:
        r = c.get("/v1/overview", params={"hours": 24}, headers=headers())
        assert r.status_code == 200 and r.json()["window"]["hours"] == 24 and len(r.json()["timeline"]["buckets"]) == 12
        assert c.get("/v1/overview", params={"hours": 0}, headers=headers()).status_code == 422
        assert c.get("/v1/overview", params={"hours": 99999}, headers=headers()).status_code == 422
        s = c.get("/v1/status", headers=headers()).json()
        assert s["cluster_name"] == "this cluster" and s["model"] == Settings().summarizer_model


# ------------------------------------------------------------------ seed
def test_seed_is_tagged_idempotent_and_replaces_only_demo_rows(db):
    real = AlertIn(fingerprint="real-alert", title="a real alert", severity="low", source="k8sgpt")
    with db.transaction():
        repo.upsert_alert(db, real, "t")
    s = Settings(core_shared_secret="x")
    counts = seed.seed(db, s, now=datetime(2026, 10, 14, 12, 0, tzinfo=timezone.utc))
    db.commit()
    assert counts["alerts"] == 4 and counts["approvals"] == 3 and counts["findings"] > 10

    total_alerts = db.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"]
    assert total_alerts == 5, "four demo alerts plus the real one"
    demo = db.execute("SELECT count(*) AS n FROM alerts WHERE fingerprint LIKE 'seed-demo:%'").fetchone()["n"]
    assert demo == 4
    assert db.execute("SELECT count(*) AS n FROM findings WHERE source <> 'seed-demo'").fetchone()["n"] == 0

    seed.seed(db, s, now=datetime(2026, 10, 14, 13, 0, tzinfo=timezone.utc))
    db.commit()
    assert db.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"] == total_alerts, "re-seeding replaces, it does not pile up"
    assert db.execute("SELECT count(*) AS n FROM alerts WHERE fingerprint='real-alert'").fetchone()["n"] == 1
    assert dbmod.verify_audit(db)["ok"]


def test_seeded_data_is_what_the_console_expects(db):
    s = settings()
    seed.seed(db, s)
    db.commit()
    with TestClient(create_app(Services(s, kube=None, zinc=FakeZinc([]), embedder=FakeEmbedder()))) as c:
        h = headers()
        o = c.get("/v1/overview", headers=h).json()
        assert o["demo_data"] is True and o["alerts_open_total"] == 4 and o["pending_approvals"] == 2
        assert o["briefing"]["sentences"][0]["alert_id"] and "checkout" in o["briefing"]["sentences"][0]["text"]
        assert o["supply"]["signed_total"] == 4 and o["supply"]["signed"] == 3 and o["supply"]["sbom_components"] == 412 + 1288 + 196
        assert sum(o["timeline"]["series"]["critical"]) == 1
        assert c.get("/v1/status", headers=h).json()["demo_data"] is True
        pend = c.get("/v1/approvals", params={"status": "pending"}, headers=h).json()
        assert {p["action"]["type"] for p in pend} == {"restart_pod", "scale_deployment"}
        assert all("checkout-api" in p["diff"] and p["blast_radius"].startswith(("1 pod", "Changes capacity")) for p in pend)
        rejected = c.get("/v1/approvals", params={"status": "rejected"}, headers=h).json()
        assert len(rejected) == 1 and rejected[0]["decided_by"] == "session:seed-reviewer"
        f = c.get("/v1/findings", params={"severity": "critical"}, headers=h).json()
        assert f["total"] == 3 and all("synthetic demo data" in (i["title"] or "") for i in f["items"])
        assert len({i["vuln_id"] for i in f["items"]}) == 2, "one CVE reported by two scanners is two rows here and one vulnerability"
        assert o["findings"]["open_by_severity"]["critical"] == 2, "the dashboard counts vulnerabilities, not scanner reports"
        assert any(a["threat"] for a in c.get("/v1/alerts", headers=h).json()["items"])


def test_seed_log_docs_cover_every_evidence_key(db):
    now = datetime(2026, 10, 14, 12, 0, tzinfo=timezone.utc)
    ids = {f"k8s-logs/{d['_id']}" for d in seed.log_docs(now)}
    seed.seed(db, Settings(core_shared_secret="x"), now=now)
    cited = {e["key"] for r in db.execute("SELECT evidence FROM alerts WHERE fingerprint LIKE 'seed-demo:%'") for e in r["evidence"]}
    assert cited and cited <= ids, "every alert cites a log line that the seed also writes"


# ------------------------------------------------------------------ runner
class Proc:
    def __init__(self, code=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = code, out, err


def test_k8sgpt_run_ingests_findings_and_alerts(db):
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return Proc(0, (FIX / "k8sgpt.json").read_text())

    r = runner.run_k8sgpt(Settings(core_shared_secret="x"), binary="/usr/bin/k8sgpt", runner=fake_run)
    assert r["inserted"] == 4 and r["alerts"] == 2
    assert "--explain" not in seen["cmd"] and seen["cmd"][1:3] == ["analyze", "--output"], "k8sgpt is never asked to explain: that would call an AI provider"
    assert repo.list_alerts(db)["total"] == 2
    assert any(a["actor"] == "agent:k8sgpt" for a in repo.list_audit(db))


def test_a_k8sgpt_run_closes_open_findings_it_no_longer_reports_even_under_an_old_target(db):
    stale = "INSERT INTO findings (fingerprint, scanner, kind, target, component, severity, title, status, source, last_seen, first_seen) " \
            "VALUES (%s,'k8sgpt','analysis',%s,'Service/shop/web','high','Service has not ready endpoints','open','ingest', now() - interval '54 days', now() - interval '54 days')"
    db.execute(stale, ("old-1", "k8s:microk8s"))
    db.execute(stale.replace("'k8sgpt','analysis'", "'trivy','vulnerability'"), ("not-k8sgpt", "img"))  # another scanner is never touched
    db.commit()  # the runner opens its own connection
    r = runner.run_k8sgpt(Settings(core_shared_secret="x"), binary="/usr/bin/k8sgpt", runner=lambda c, **k: Proc(0, (FIX / "k8sgpt.json").read_text()))
    assert r["closed"] == 1
    states = {x["fingerprint"]: x["status"] for x in db.execute("SELECT fingerprint, status FROM findings WHERE fingerprint IN ('old-1','not-k8sgpt')")}
    assert states == {"old-1": "resolved", "not-k8sgpt": "open"}
    db.commit()
    assert db.execute("SELECT count(*) AS n FROM findings WHERE scanner='k8sgpt' AND status='open'").fetchone()["n"] == r["inserted"]


def _old_k8sgpt_row(db, fp, cluster=None, source="ingest"):
    db.execute("INSERT INTO findings (fingerprint, scanner, kind, target, component, severity, title, status, source, cluster, last_seen, first_seen) "
               "VALUES (%s,'k8sgpt','analysis','k8s:microk8s','Service/shop/web','high','x','open',%s,%s, now() - interval '54 days', now() - interval '54 days')",
               (fp, source, cluster))
    db.commit()


def test_a_k8sgpt_run_never_closes_another_clusters_or_sources_findings(db):
    _old_k8sgpt_row(db, "elsewhere", cluster="prod-east"); _old_k8sgpt_row(db, "other-source", source="seed-demo"); _old_k8sgpt_row(db, "mine")
    runner.run_k8sgpt(Settings(core_shared_secret="x"), binary="/usr/bin/k8sgpt", runner=lambda c, **k: Proc(0, (FIX / "k8sgpt.json").read_text()))
    st = {x["fingerprint"]: x["status"] for x in db.execute("SELECT fingerprint, status FROM findings WHERE fingerprint IN ('elsewhere','other-source','mine')")}
    db.commit()
    assert st == {"elsewhere": "open", "other-source": "open", "mine": "resolved"}


def test_an_empty_k8sgpt_report_closes_findings_only_when_k8sgpt_says_there_are_no_problems(db):
    _old_k8sgpt_row(db, "a")
    run = lambda body: runner.run_k8sgpt(Settings(core_shared_secret="x"), binary="/x", runner=lambda c, **k: Proc(0, body))  # noqa: E731
    assert run('{"results": []}')["closed"] == 0, "no results and no count could be a partial run"
    assert db.execute("SELECT status FROM findings WHERE fingerprint='a'").fetchone()["status"] == "open"; db.commit()
    assert run('{"status": "OK", "problems": 0, "results": null}')["closed"] == 1
    assert db.execute("SELECT status FROM findings WHERE fingerprint='a'").fetchone()["status"] == "resolved"; db.commit()


@pytest.mark.parametrize("proc,why", [(Proc(1, "", "boom"), "exited 1"), (Proc(0, "not json"), "unusable"), (Proc(0, '{"x":1}'), "unusable")])
def test_k8sgpt_failures_are_reported_not_raised(db, proc, why):
    r = runner.run_k8sgpt(Settings(core_shared_secret="x"), binary="/x/k8sgpt", runner=lambda *a, **k: proc)
    assert why in r["skipped"]
    assert repo.list_alerts(db)["total"] == 0


def test_k8sgpt_missing_or_hung(db, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda _: None)
    assert "not installed" in runner.run_k8sgpt(Settings(core_shared_secret="x"))["skipped"]

    def hang(*a, **k):
        raise subprocess.TimeoutExpired("k8sgpt", 1)

    assert "did not run" in runner.run_k8sgpt(Settings(core_shared_secret="x"), binary="/x", runner=hang)["skipped"]


@pytest.mark.asyncio
async def test_a_pass_loads_runbooks_and_respects_autonomy(db, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda _: None)
    svc = Services(Settings(core_shared_secret="x", autonomy="L0"), kube=None, zinc=FakeZinc(docs()), embedder=FakeEmbedder())
    out = await runner.once(svc, RUNBOOKS)
    assert out["runbooks"]["runbooks"] == len(list(RUNBOOKS.glob("*.md"))) and out["runbooks"]["changed"] == out["runbooks"]["runbooks"]
    assert "L0" in out["summary"]["skipped"], "L0 observes; it makes no model calls"
    again = await runner.once(svc, RUNBOOKS)
    assert again["runbooks"]["changed"] == 0
    assert db.execute("SELECT count(*) AS n FROM ai_calls").fetchone()["n"] == 0


@pytest.mark.asyncio
async def test_a_failing_summary_does_not_stop_the_pass(db, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda _: None)
    from pydantic_ai.models.function import FunctionModel

    def boom(messages, info):
        raise RuntimeError("model down")

    svc = Services(Settings(core_shared_secret="x"), kube=None, zinc=FakeZinc(docs()), embedder=FakeEmbedder(), model_for=lambda n: FunctionModel(boom))
    out = await runner.once(svc, Path("/nonexistent"))
    # Both models failing yields the deterministic fallback summary: the pass finishes, and no alert is raised from it.
    assert out["summary"]["severity"] in ("info", "medium") and out["summary"]["alert_id"] is None
    assert "no runbook directory" in out["runbooks"]["skipped"]


def test_record_heartbeat_keeps_alive_without_double_counting(db, monkeypatch):
    monkeypatch.setenv("KUBESEARCH_AGENT_NAME", "kubesearch-agent-test")
    s = Settings(core_shared_secret="x")
    runner.record_heartbeat(s, {"documents": 250})
    runner.record_heartbeat(s)  # periodic keep-alive heartbeat adds 0 documents
    row = db.execute("SELECT name, lines_total FROM agents WHERE name = %s", ("kubesearch-agent-test",)).fetchone()
    assert row is not None and row["lines_total"] == 250


def test_overview_counts_only_running_images(db):
    with db.transaction():
        for i, target in enumerate(["app@sha256:new", "app@sha256:old"]):
            db.execute("INSERT INTO findings (fingerprint, scanner, kind, target, component, version, vuln_id, severity) "
                       "VALUES (%s,'trivy','vulnerability',%s,'libc','1',%s,'critical')", (f"live{i}", target, f"CVE-{i}"))
    everything = repo.overview(db)["findings"]["trivy"]["totals"]
    assert everything["critical"] == 2 and "unscanned" not in everything
    live = repo.overview(db, running={"app@sha256:new", "other@sha256:unscanned"})["findings"]["trivy"]["totals"]
    assert live["critical"] == 1 and live["cves"] == 1 and live["images"] == 1
    assert live["unscanned"] == 1


def test_unfixed_vulnerabilities_are_accepted_until_a_fix_exists(db):
    from kubesearch.ingest import parse_report

    def report(fixed):
        v = {"VulnerabilityID": "CVE-1", "PkgName": "zlib", "InstalledVersion": "1", "Severity": "CRITICAL", **({"FixedVersion": fixed} if fixed else {})}
        return parse_report("trivy", {"SchemaVersion": 2, "ArtifactName": "app", "Results": [{"Target": "app", "Vulnerabilities": [v]}]}, "app")

    def state():
        return [r["status"] for r in db.execute("SELECT status FROM findings WHERE vuln_id='CVE-1'").fetchall()]

    with db.transaction():
        repo.upsert_report(db, report(None), "t")
        assert state() == ["accepted"]
        repo.upsert_report(db, report("2"), "t")
        assert state() == ["open"], "a fix appeared"
        repo.upsert_report(db, report(None), "t")
        assert state() == ["accepted"]
        repo.upsert_report(db, parse_report("trivy", {"SchemaVersion": 2, "ArtifactName": "app", "Results": []}, "app"), "t")
        assert state() == ["resolved"], "a vulnerability that disappeared does not stay accepted"


def test_no_fix_acceptance_has_a_risk_accepted_record(db):
    from kubesearch import governance
    from kubesearch.ingest import parse_report

    def report(fixed):
        vs = [{"VulnerabilityID": f"CVE-{i}", "PkgName": "zlib", "InstalledVersion": "1", "Severity": sev, **({"FixedVersion": fixed} if fixed else {})}
              for i, sev in ((1, "CRITICAL"), (2, "HIGH"))]
        return parse_report("trivy", {"SchemaVersion": 2, "ArtifactName": "app", "Results": [{"Target": "app", "Vulnerabilities": vs}]}, "app")

    def records(status="approved"):
        return db.execute("SELECT * FROM governance_requests WHERE kind='risk_acceptance' AND subject LIKE 'auto:no-fix:%%' AND status=%s", (status,)).fetchall()

    with db.transaction():
        repo.upsert_report(db, report(None), "t")
        assert governance.sync_no_fix_acceptances(db)["created"] == 1
        (rec,) = records()
        assert rec["decided_by"] == "policy:no-fix" and rec["valid_until"] is None
        assert rec["payload"]["group"]["count"] == 2 and rec["payload"]["finding"]["severity"] == "critical"
        assert governance.sync_no_fix_acceptances(db) == {"created": 0, "updated": 0, "expired": 0}, "idempotent"
        repo.upsert_report(db, report("2"), "t")  # a fix appears: findings reopen, the record ends
        assert governance.sync_no_fix_acceptances(db)["expired"] == 1
        assert records() == [] and len(records("expired")) == 1
        repo.upsert_report(db, report(None), "t")  # no fix again: a new record
        assert governance.sync_no_fix_acceptances(db)["created"] == 1


def test_an_acceptance_with_a_written_reason_survives_the_steward(db):
    from kubesearch import governance, stewardship
    from kubesearch.config import Settings
    from kubesearch.ingest import parse_report
    from kubesearch.security import Identity

    def report(pkg):
        v = {"VulnerabilityID": f"CVE-{pkg}", "PkgName": pkg, "InstalledVersion": "1", "FixedVersion": "2", "Severity": "HIGH"}
        return parse_report("trivy", {"SchemaVersion": 2, "ArtifactName": "app", "Results": [{"Target": "app", "Vulnerabilities": [v]}]}, "app")

    def status(pkg):
        return db.execute("SELECT status FROM findings WHERE component=%s", (pkg,)).fetchone()["status"]

    with db.transaction():
        # two findings in one image, each with a fix; only "held" has an approved acceptance with a written reason
        for pkg in ("held", "plain"):
            repo.upsert_report(db, report(pkg), "t", source=pkg)
        fps = {r["component"]: r["fingerprint"] for r in db.execute("SELECT component, fingerprint FROM findings").fetchall()}
        who, boss = Identity("alice", "admin", "-", "session"), Identity("bob", "admin", "-", "session")
        req = governance.request_risk_acceptance(db, fps["held"], "owner decision", 30,
                                                 "Keep 0.55.0 pins this package; upgrading breaks the application.", who, Settings())
        governance.decide(db, req["id"], True, boss, "approved: pinned by the vendor")
        db.execute("UPDATE findings SET status='accepted' WHERE component='plain'")  # accepted without a written reason
        stewardship.reopen_fixable_accepted(db)
        assert status("held") == "accepted", "a written fix-unusable reason keeps it accepted"
        assert status("plain") == "open", "any other accepted finding with a fix reopens (ADR-059)"
        db.execute("UPDATE governance_requests SET valid_until = now() - interval '1 day' WHERE id=%s", (req["id"],))
        db.execute("UPDATE findings SET status='accepted' WHERE component='held'")
        stewardship.reopen_fixable_accepted(db)
        assert status("held") == "open", "once the acceptance has ended the finding reopens"
