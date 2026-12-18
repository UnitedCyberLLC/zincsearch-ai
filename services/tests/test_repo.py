from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from helpers import FakeKube
from kubesearch import db as dbmod, repo
from kubesearch.config import Settings
from kubesearch.ingest import ReportError, parse_report
from kubesearch.models import AlertIn, ProposalIn, RestartPod, ScaleDeployment
from kubesearch.security import Identity

ALICE = Identity("alice", "admin", "-", "session")
BOB = Identity("bob", "admin", "-", "session")

FIX = Path(__file__).parent / "fixtures"


def alert(**kw):
    base = dict(fingerprint="fp1", title="Pod shop/checkout: OOMKilled", severity="medium", source="k8sgpt", namespace="shop")
    return AlertIn(**{**base, **kw})


def settings(**kw) -> Settings:
    return Settings(core_shared_secret="x", **kw)


# ------------------------------------------------------------------ alerts
def test_alert_upsert_dedupes_escalates_and_reopens(db):
    with db.transaction():
        a, created = repo.upsert_alert(db, alert(), "system")
        b, created2 = repo.upsert_alert(db, alert(severity="critical", summary="now with a summary"), "system")
        c, _ = repo.upsert_alert(db, alert(severity="low"), "system")
    assert (a, created, created2) == (b, True, False) and c == a
    row = repo.get_alert(db, a)
    assert row["count"] == 3
    assert row["severity"] == "critical", "severity only goes up"
    assert row["summary"] == "now with a summary"

    with db.transaction():
        repo.set_alert_status(db, a, "resolved", "session:alice")
        repo.upsert_alert(db, alert(), "system")
    assert repo.get_alert(db, a)["status"] == "open", "a resolved alert that fires again reopens"


def test_alert_listing_filters_and_orders_by_severity(db):
    with db.transaction():
        repo.upsert_alert(db, alert(fingerprint="a", severity="low", title="low one"), "s")
        repo.upsert_alert(db, alert(fingerprint="b", severity="critical", title="critical one", namespace="pay"), "s")
        repo.upsert_alert(db, alert(fingerprint="c", severity="high", title="high one"), "s")
    items = repo.list_alerts(db)["items"]
    assert [i["severity"] for i in items] == ["critical", "high", "low"]
    assert repo.list_alerts(db, severity="high")["total"] == 1
    assert repo.list_alerts(db, q="pay")["total"] == 1, "free text matches namespace"
    assert repo.list_alerts(db, q="%")["total"] == 0, "a typed % is literal text, not a wildcard"
    assert repo.list_alerts(db, q="_ne")["total"] == 0 and repo.list_alerts(db, q="one")["total"] == 3


def test_status_of_missing_alert(db):
    with pytest.raises(repo.NotFound):
        repo.set_alert_status(db, 999, "resolved", "x")
    with pytest.raises(repo.NotFound):
        repo.get_alert(db, 999)


# ------------------------------------------------------------------ findings
def load(name):
    return json.loads((FIX / name).read_text())


def test_report_ingest_inserts_updates_and_resolves(db):
    first = parse_report("trivy", load("trivy-fs.json"))
    with db.transaction():
        r1 = repo.upsert_report(db, first, "token:ci")
    assert r1["inserted"] == 11 and r1["updated"] == 0 and r1["resolved"] == 0

    with db.transaction():
        r2 = repo.upsert_report(db, first, "token:ci")
    assert r2["inserted"] == 0 and r2["updated"] == 11

    trimmed = parse_report("trivy", load("trivy-fs.json"))
    gone = trimmed.findings.pop()
    with db.transaction():
        r3 = repo.upsert_report(db, trimmed, "token:ci")
    assert r3["resolved"] == 1
    row = db.execute("SELECT status, resolved_at FROM findings WHERE fingerprint=%s", (gone.fingerprint,)).fetchone()
    assert row["status"] == "resolved" and row["resolved_at"] is not None

    with db.transaction():
        repo.upsert_report(db, first, "token:ci")
    assert db.execute("SELECT status FROM findings WHERE fingerprint=%s", (gone.fingerprint,)).fetchone()["status"] == "open", "it comes back"


def test_reports_for_other_targets_are_not_resolved_by_each_other(db):
    a = parse_report("grype", load("grype-dir.json"), target="img-a")
    b = parse_report("grype", load("grype-dir.json"), target="img-b")
    with db.transaction():
        repo.upsert_report(db, a, "x"); repo.upsert_report(db, b, "x")
        b.findings.clear()
        repo.upsert_report(db, b, "x")
    assert db.execute("SELECT count(*) AS n FROM findings WHERE target='img-a' AND status='open'").fetchone()["n"] == 8
    assert db.execute("SELECT count(*) AS n FROM findings WHERE target='img-b' AND status='open'").fetchone()["n"] == 0


def test_vex_accepted_findings_stay_accepted(db):
    with db.transaction():
        repo.upsert_report(db, parse_report("cyclonedx", load("cyclonedx-small.json")), "x")
    acc = db.execute("SELECT status FROM findings WHERE vuln_id='CVE-2099-0002'").fetchone()
    assert acc["status"] == "accepted"
    assert repo.list_findings(db, status="open")["total"] == 2  # the SBOM record and the open CVE
    # the kind filter separates them, so a "vulnerabilities" count does not include other records
    assert repo.list_findings(db, status="open", kind="vulnerability")["total"] == 1
    assert repo.list_findings(db, status="open", kind="sbom")["total"] == 1


def test_cosign_failure_creates_an_alert_and_audit_entries(db):
    rep = parse_report("cosign", {"image": "registry.example/cart:2", "verified": False, "error": "no matching signatures"})
    with db.transaction():
        out = repo.upsert_report(db, rep, "token:ci")
    assert out["alerts"] == 1
    assert repo.list_alerts(db, severity="high")["total"] == 1
    actions = [r["action"] for r in repo.list_audit(db)]
    assert "ingest" in actions and "alert.create" in actions
    assert dbmod.verify_audit(db)["ok"]


def test_findings_summary(db):
    with db.transaction():
        repo.upsert_report(db, parse_report("trivy", load("trivy-fs.json")), "x")
        repo.upsert_report(db, parse_report("cosign", load("cosign-verify.json")), "x")
    s = repo.findings_summary(db)
    assert s["open_by_severity"]["critical"] == 5 and s["open_by_scanner"]["trivy"] == 11
    assert s["signatures"] == {"verified": 1, "total": 1}
    assert s["fixable"] == 0 and s["trivy"]["totals"]["deferred"] >= 1  # a third-party target: its fixes wait on an upstream release


def _first_party_report(os_class: str):
    doc = load("trivy-fs.json")
    doc["ArtifactName"] = "localhost:32000/kubesearch-keep-api@sha256:" + "a" * 64
    for i, r in enumerate(doc["Results"]):
        r["Class"] = os_class if i == 0 else "lang-pkgs"
    return parse_report("trivy", doc)


def test_deferred_findings_leave_the_fixable_counts_but_stay_listed(db):
    with db.transaction():
        repo.upsert_report(db, _first_party_report("os-pkgs"), "x")
    n_fixed = repo.list_findings(db, kind="vulnerability", fixable=True)["total"]
    n_deferred = repo.list_findings(db, kind="vulnerability", deferred=True)["total"]
    assert n_fixed >= 1 and n_deferred >= 1  # first-party OS packages stay fixable; application packages are deferred
    row = repo.list_findings(db, kind="vulnerability", deferred=True)["items"][0]
    assert row["data"]["deferred"]["reason"] == "application-package"
    totals = repo.trivy_by_cluster(db)["totals"]
    assert totals["deferred"] >= 1 and totals["fixable"] >= 1


def test_a_rescan_keeps_the_first_deferral_date(db):
    with db.transaction():
        repo.upsert_report(db, _first_party_report("lang-pkgs"), "x")
        db.execute("UPDATE findings SET data = jsonb_set(data, '{deferred,since}', to_jsonb('2026-11-20T00:00:00+00:00'::text))")
        repo.upsert_report(db, _first_party_report("lang-pkgs"), "x")
    d = repo.list_findings(db, kind="vulnerability", deferred=True)["items"][0]["data"]["deferred"]
    assert d["since"].startswith("2026-11-20") and d["until"].startswith("2026-12-20")


def test_an_expired_deferral_counts_as_fixable_again(db):
    with db.transaction():
        repo.upsert_report(db, _first_party_report("lang-pkgs"), "x")
        db.execute("UPDATE findings SET data = jsonb_set(data, '{deferred,until}', to_jsonb('2026-01-01T00:00:00+00:00'::text))")
    assert repo.list_findings(db, kind="vulnerability", deferred=True)["total"] == 0
    assert repo.list_findings(db, kind="vulnerability", fixable=True)["total"] >= 1


# ------------------------------------------------------------------ approvals
def proposal(**kw):
    base = dict(action=RestartPod(namespace="shop", pod="checkout-1"), rationale="Pod is crash-looping after an OOM kill.")
    return ProposalIn(**{**base, **kw})


def test_proposing_records_a_pending_approval_and_touches_nothing(db):
    kube = FakeKube()
    with db.transaction():
        row = repo.create_approval(db, proposal(), "agent:log-summarizer", settings(), kube)
    assert row["status"] == "pending" and row["level"] == 2
    assert "checkout-1" in row["diff"] and "ReplicaSet/checkout-abc" in row["blast_radius"] and "4 restart" in row["blast_radius"]
    assert kube.writes == []


def test_the_server_computes_diff_and_blast_radius_not_the_caller():
    with pytest.raises(ValidationError):
        ProposalIn.model_validate({"action": {"type": "restart_pod", "namespace": "shop", "pod": "x"}, "rationale": "r", "diff": "everything is fine"})
    with pytest.raises(ValidationError):
        ProposalIn.model_validate({"action": {"type": "restart_pod", "namespace": "shop", "pod": "x", "force": True}, "rationale": "r"})
    with pytest.raises(ValidationError):
        ProposalIn.model_validate({"action": {"type": "restart_pod", "namespace": "shop", "pod": "x"}, "rationale": "r", "blast_radius": "none"})


@pytest.mark.parametrize("bad", [
    {"type": "restart_pod", "namespace": "kube-system", "pod": "coredns-1"},
    {"type": "restart_pod", "namespace": "kube-public", "pod": "x"},
    {"type": "restart_pod", "namespace": "Shop", "pod": "x"},
    {"type": "restart_pod", "namespace": "shop", "pod": "a b"},
    {"type": "restart_pod", "namespace": "shop", "pod": "../etc"},
    {"type": "scale_deployment", "namespace": "shop", "deployment": "cart", "replicas": 0},
    {"type": "scale_deployment", "namespace": "shop", "deployment": "cart", "replicas": 11},
    {"type": "scale_deployment", "namespace": "kube-node-lease", "deployment": "x", "replicas": 2},
    {"type": "delete_namespace", "namespace": "shop"},
    {"type": "exec", "command": "rm -rf /"},
])
def test_actions_outside_the_allowlist_are_rejected(bad):
    with pytest.raises(ValidationError):
        ProposalIn.model_validate({"action": bad, "rationale": "r"})


def test_unsafe_or_missing_targets_are_refused(db):
    kube = FakeKube()
    with pytest.raises(repo.Conflict, match="no controller"):
        repo.create_approval(db, proposal(action=RestartPod(namespace="shop", pod="bare")), "agent:x", settings(), kube)
    with pytest.raises(repo.Conflict, match="does not exist"):
        repo.create_approval(db, proposal(action=RestartPod(namespace="shop", pod="ghost")), "agent:x", settings(), kube)
    with pytest.raises(repo.Conflict, match="does not exist"):
        repo.create_approval(db, proposal(action=ScaleDeployment(namespace="shop", deployment="ghost", replicas=2)), "agent:x", settings(), kube)
    with pytest.raises(repo.NotFound):
        repo.create_approval(db, proposal(alert_id=404), "agent:x", settings(), kube)


def test_scale_proposal_describes_the_change_and_hpa_warning(db):
    with db.transaction():
        row = repo.create_approval(db, proposal(action=ScaleDeployment(namespace="shop", deployment="cart", replicas=5)), "agent:x", settings(), FakeKube())
    assert "replicas 3 -> 5" in row["diff"] and "HorizontalPodAutoscaler" in row["blast_radius"]


def test_unreachable_cluster_is_stated_not_guessed(db):
    with db.transaction():
        row = repo.create_approval(db, proposal(), "agent:x", settings(), FakeKube(up=False))
    assert row["blast_radius"].startswith("Unknown")


def test_approval_state_machine(db):
    kube = FakeKube()
    with db.transaction():
        a = repo.create_approval(db, proposal(), "agent:x", settings(), kube)["id"]
    with pytest.raises(repo.Conflict, match="needs a reason"):
        repo.decide(db, a, True, ALICE, " ", settings(), kube)
    db.rollback()
    with db.transaction():
        row = repo.decide(db, a, True, ALICE, "Looks right", settings(), kube)
    assert row["status"] == "approved" and row["decided_by"] == "session:alice"
    assert kube.writes == [], "level 2 never executes anything"
    with pytest.raises(repo.Conflict, match="already approved"):
        repo.decide(db, a, False, BOB, "late", settings(), kube)


def test_the_creator_cannot_decide_their_own_proposal(db):
    with db.transaction():
        a = repo.create_approval(db, proposal(), ALICE.actor, settings(), FakeKube(), source="user", created_by_user=ALICE.user)["id"]
    with pytest.raises(repo.Forbidden):
        repo.decide(db, a, True, ALICE, "self approve", settings(), FakeKube())


def test_the_creator_cannot_approve_by_signing_in_another_way(db):
    """Same person, different credential: an approve-scoped token or Basic auth is still alice."""
    with db.transaction():
        a = repo.create_approval(db, proposal(), ALICE.actor, settings(), FakeKube(), source="user", created_by_user=ALICE.user)["id"]
    for other in (Identity("alice", "admin", "approve", "token"), Identity("alice", "admin", "-", "basic")):
        with pytest.raises(repo.Forbidden, match="creator"):
            repo.decide(db, a, True, other, "same person", settings(), FakeKube())
        db.rollback()
    assert repo.get_approval(db, a)["status"] == "pending"
    with db.transaction():
        assert repo.decide(db, a, True, BOB, "reviewed", settings(), FakeKube())["status"] == "approved"


def test_credentials_without_approve_rights_cannot_decide_even_if_the_route_is_bypassed(db):
    with db.transaction():
        a = repo.create_approval(db, proposal(), "agent:x", settings(), FakeKube())["id"]
    for weak in (Identity("bob", "admin", "read", "token"), Identity("bob", "admin", "ingest", "token")):
        with pytest.raises(repo.Forbidden, match="may not approve"):
            repo.decide(db, a, True, weak, "sneaky", settings(), FakeKube())
    assert repo.get_approval(db, a)["status"] == "pending"


def test_reject_and_expiry(db):
    with db.transaction():
        a = repo.create_approval(db, proposal(), "agent:x", settings(), FakeKube())["id"]
        b = repo.create_approval(db, proposal(), "agent:x", settings(approval_ttl_hours=1), FakeKube())["id"]
    with db.transaction():
        assert repo.decide(db, a, False, ALICE, "", settings(), FakeKube())["status"] == "rejected"
    db.execute("UPDATE approvals SET expires_at = now() - interval '1 minute' WHERE id=%s", (b,))
    db.commit()
    assert repo.get_approval(db, b)["status"] == "expired"
    with pytest.raises(repo.Conflict, match="already expired"):
        repo.decide(db, b, True, ALICE, "too late", settings(), FakeKube())


def test_level3_is_blocked_unless_autonomy_and_the_switch_are_both_on(db):
    kube = FakeKube()
    for cfg in (settings(autonomy="L3", l3_execute=False), settings(autonomy="L2", l3_execute=True)):
        with db.transaction():
            a = repo.create_approval(db, proposal(), "agent:x", cfg, kube)["id"]
            assert repo.get_approval(db, a)["level"] == 2
    on = settings(autonomy="L3", l3_execute=True)
    with db.transaction():
        a = repo.create_approval(db, proposal(), "agent:x", on, kube)["id"]
    assert repo.get_approval(db, a)["level"] == 3
    # the operator flips the switch off between proposal and approval: still blocked
    with db.transaction():
        row = repo.decide(db, a, True, ALICE, "go ahead", settings(autonomy="L3", l3_execute=False), kube)
    assert row["status"] == "failed" and "disabled" in row["execution_result"]["error"]
    assert kube.writes == []


def test_level3_executes_only_the_approved_action(db):
    kube = FakeKube()
    on = settings(autonomy="L3", l3_execute=True)
    with db.transaction():
        a = repo.create_approval(db, proposal(), "agent:x", on, kube)["id"]
        b = repo.create_approval(db, proposal(action=ScaleDeployment(namespace="shop", deployment="cart", replicas=2)), "agent:x", on, kube)["id"]
    with db.transaction():
        row = repo.decide(db, a, True, ALICE, "restart it", on, kube)
    assert row["status"] == "executed" and row["execution_result"] == {"deleted": "shop/checkout-1"}
    assert kube.writes == [("delete_pod", ("shop", "checkout-1"))]
    with db.transaction():
        repo.decide(db, b, False, ALICE, "no", on, kube)
    assert kube.writes == [("delete_pod", ("shop", "checkout-1"))], "a rejected proposal does nothing"
    actions = [r["action"] for r in repo.list_audit(db)]
    assert "approval.executed" in actions and "approval.approve" in actions and "approval.reject" in actions
    assert dbmod.verify_audit(db)["ok"]


def test_level3_failure_is_recorded(db):
    kube = FakeKube()
    on = settings(autonomy="L3", l3_execute=True)
    with db.transaction():
        a = repo.create_approval(db, proposal(), "agent:x", on, kube)["id"]
    kube.up = False
    with db.transaction():
        row = repo.decide(db, a, True, ALICE, "try", on, kube)
    assert row["status"] == "failed" and "KubeError" in row["execution_result"]["error"]


def test_overview(db):
    with db.transaction():
        repo.upsert_alert(db, alert(fingerprint="o1", severity="critical"), "x")
        repo.upsert_alert(db, alert(fingerprint="seed-demo:o2", severity="high"), "x")
        repo.create_approval(db, proposal(), "agent:x", settings(), FakeKube())
    o = repo.overview(db)
    assert o["alerts_open"]["critical"] == 1 and o["alerts_open"]["high"] == 1 and o["alerts_open_total"] == 2
    assert o["pending_approvals"] == 1 and o["demo_data"] is True and o["briefing"] is None


# ------------------------------------------------------------------ k8sgpt auto-resolve and endpoint grace
@pytest.fixture
def notifying(monkeypatch):
    from kubesearch import config

    monkeypatch.setenv("KUBESEARCH_NOTIFY_CHANNELS", "webhook")
    config.get_settings.cache_clear()
    yield
    config.get_settings.cache_clear()


def _oom(pod: str) -> dict:
    return {"kind": "Pod", "name": f"shop/{pod}", "parentObject": "",
            "error": [{"Text": f"the last termination reason is OOMKilled container=app pod={pod}"}]}


def _svc(name: str = "payments") -> dict:
    return {"kind": "Service", "name": f"shop/{name}", "parentObject": "",
            "error": [{"Text": "Service has not ready endpoints, expected label app=payments"}]}


_CHATTER = {"kind": "ConfigMap", "name": "shop/cfg", "error": [{"Text": "ConfigMap shop/cfg is not used"}], "parentObject": ""}


def ingest(db, *results: dict, status: str = "ProblemDetected"):
    with db.transaction():
        return repo.upsert_report(db, parse_report("k8sgpt", {"status": status, "results": list(results) or None}), "agent:k8sgpt")


def states(db) -> dict[str, tuple[str, int]]:
    return {r["title"].split(":")[0]: (r["status"], r["missed"]) for r in db.execute("SELECT title, status, missed FROM alerts").fetchall()}


def n_notifications(db) -> int:
    return db.execute("SELECT count(*) AS n FROM notifications").fetchone()["n"]


def test_alert_resolves_after_two_missing_reports(db):
    ingest(db, _oom("checkout-7d9f8b6c4-x2k9p"))
    ingest(db, _CHATTER)
    assert states(db)["Pod shop/checkout-7d9f8b6c4-x2k9p"] == ("open", 1)
    ingest(db, _CHATTER)
    assert states(db)["Pod shop/checkout-7d9f8b6c4-x2k9p"][0] == "resolved"


def test_one_missing_report_keeps_alert_open(db):
    ingest(db, _oom("checkout-7d9f8b6c4-x2k9p"))
    ingest(db, _CHATTER)
    assert states(db)["Pod shop/checkout-7d9f8b6c4-x2k9p"] == ("open", 1)


def test_reappearing_finding_resets_miss_counter(db):
    ingest(db, _oom("checkout-7d9f8b6c4-x2k9p"))
    ingest(db, _CHATTER)
    ingest(db, _oom("checkout-5c7d6f9b8-q4w2k"))  # a rollout renames the pod; same alert
    assert db.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"] == 1
    assert next(iter(states(db).values())) == ("open", 0)
    ingest(db, _CHATTER)
    assert next(iter(states(db).values())) == ("open", 1)


def test_auto_resolve_notifies_nobody_and_audits(db, notifying):
    ingest(db, _oom("checkout-7d9f8b6c4-x2k9p"))
    sent = n_notifications(db)
    assert sent == 1
    ingest(db, _CHATTER)
    ingest(db, _CHATTER)
    assert n_notifications(db) == sent
    rows = db.execute("SELECT detail FROM audit_log WHERE action='alert.status'").fetchall()
    assert [r["detail"]["reason"] for r in rows] == ["absent from 2 consecutive k8sgpt reports"]


def test_empty_or_invalid_report_resolves_nothing(db):
    ingest(db, _oom("checkout-7d9f8b6c4-x2k9p"))
    for _ in range(3):
        ingest(db, status="OK")  # results: null
    with pytest.raises(ReportError):
        parse_report("k8sgpt", {"hello": "world"})
    assert next(iter(states(db).values())) == ("open", 0)


def test_other_source_alerts_untouched(db):
    for src, fp in (("agent", "agent:a"), ("cosign", "cosign:unsigned:r|"), ("trivy", "t1")):
        repo.upsert_alert(db, alert(fingerprint=fp, source=src, severity="high", title=f"{src} alert"), "t")
    db.commit()
    for _ in range(3):
        ingest(db, _CHATTER)
    assert {r["source"]: (r["status"], r["missed"]) for r in db.execute("SELECT source, status, missed FROM alerts")} == {
        "agent": ("open", 0), "cosign": ("open", 0), "trivy": ("open", 0)}


def test_acknowledged_alert_also_resolves(db):
    ingest(db, _oom("checkout-7d9f8b6c4-x2k9p"))
    db.execute("UPDATE alerts SET status='acknowledged'")
    db.commit()
    ingest(db, _CHATTER)
    ingest(db, _CHATTER)
    assert next(iter(states(db).values()))[0] == "resolved"


def test_not_ready_endpoints_held_for_n_minutes(db, notifying):
    ingest(db, _svc())
    assert states(db)["Service shop/payments"] == ("suppressed", 0)
    assert n_notifications(db) == 0
    ingest(db, _svc())  # still inside the grace period
    assert states(db)["Service shop/payments"][0] == "suppressed" and n_notifications(db) == 0


def test_held_alert_promoted_and_notified_after_n_minutes(db, notifying):
    ingest(db, _svc())
    db.execute("UPDATE alerts SET first_seen = now() - interval '11 minutes'")
    db.commit()
    ingest(db, _svc())
    assert states(db)["Service shop/payments"][0] == "open"
    assert n_notifications(db) == 1
    assert db.execute("SELECT event FROM notifications").fetchone()["event"] == "firing"
    ingest(db, _svc())  # already open: no second message
    assert n_notifications(db) == 1


def test_held_alert_resolves_quietly_when_rollout_finishes(db, notifying):
    ingest(db, _svc())
    ingest(db, _CHATTER)
    assert states(db)["Service shop/payments"] == ("suppressed", 1)
    ingest(db, _CHATTER)
    assert states(db)["Service shop/payments"][0] == "resolved"
    assert n_notifications(db) == 0


def test_other_messages_not_held(db, notifying):
    ingest(db, _oom("checkout-7d9f8b6c4-x2k9p"))
    assert states(db)["Pod shop/checkout-7d9f8b6c4-x2k9p"][0] == "open" and n_notifications(db) == 1
    pod_not_ready = {"kind": "Pod", "name": "shop/web-x", "parentObject": "", "error": [{"Text": "Pod is not ready"}]}
    ingest(db, _oom("checkout-7d9f8b6c4-x2k9p"), pod_not_ready)
    assert states(db)["Pod shop/web-x"][0] == "open"


def test_agent_observability_summarises_models_mcp_calls_and_agent_writes(db):
    db.execute("INSERT INTO ai_calls (kind, model, prompt_hash, latency_ms, outcome) VALUES ('summarize','m1','h',1000,'ok'),('summarize','m1','h',3000,'invalid_output'),('ask','m2','h',500,'error')")
    repo.record_mcp_call(db, "list_alerts", "token:claude", ["status", "limit"], 12, "ok")
    repo.record_mcp_call(db, "list_alerts", "token:claude", ["status"], 8, "ok")
    repo.record_mcp_call(db, "propose_remediation", "token:claude", ["action"], 5, "rejected")
    dbmod.audit(db, "agent:detection-triage", "alert.status", "alert", 7, {"status": "resolved"})
    db.execute("INSERT INTO agents (name, registered_by) VALUES ('node-1', 'x')")
    out = repo.agent_observability(db, 24)
    assert out["summary"] == {"model_calls": 3, "model_ok": 1, "mcp_calls": 3, "mcp_ok": 2, "mcp_tools_used": 2, "agents_online": 1,
                              "agents_stale": 0, "k8sgpt_open": 0, "k8sgpt_skips": 0}
    m1 = next(m for m in out["models"] if m["model"] == "m1")
    assert (m1["calls"], m1["ok"], m1["invalid"], m1["errors"]) == (2, 1, 1, 0)
    la = next(t for t in out["tools"] if t["tool"] == "list_alerts")
    assert (la["calls"], la["ok"], la["callers"]) == (2, 2, 1)
    assert any(w["actor"] == "agent:detection-triage" for w in out["writes"])
    assert {e["source"] for e in out["recent"]} == {"model", "mcp", "audit"}
    row = db.execute("SELECT arg_names FROM mcp_calls WHERE tool='list_alerts' ORDER BY id LIMIT 1").fetchone()
    assert row["arg_names"] == ["limit", "status"]  # names only, never values
