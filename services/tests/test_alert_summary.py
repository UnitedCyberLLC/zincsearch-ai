from __future__ import annotations

import pytest
from pydantic_ai.exceptions import UnexpectedModelBehavior

from kubesearch import repo
from kubesearch.agent import alert_summary
from kubesearch.agent.alert_summary import AlertSummary
from kubesearch.config import Settings
from kubesearch.models import AlertIn
from test_agent import SEEDED, scripted
from test_rag import FakeEmbedder

S = Settings(agent_output_mode="tool", assistant_mode="tools", core_shared_secret="x")


def make_alert(db, fp, title, severity="high", status="open", ns="shop", summary=None, source="agent"):
    aid, _ = repo.upsert_alert(db, AlertIn(fingerprint=fp, title=title, severity=severity, source=source, namespace=ns, summary=summary), "test")
    if status != "open":
        repo.set_alert_status(db, aid, status, "test")
    db.commit()
    return aid


def reply(alert_id, **kw):
    return {"headline": "One service is crash-looping", "severity": "high", "overview": "checkout is restarting after OOM kills.",
            "issues": [{"alert_id": alert_id, "statement": "checkout was OOMKilled repeatedly", "runbooks": kw.get("runbooks", [])}],
            "next_steps": ["Check the memory limit"], "commands": ["kubectl get pods -n shop", "kubectl delete pod checkout -n shop"]}


@pytest.mark.asyncio
async def test_counts_are_exact_and_resolved_alerts_are_left_out(db):
    a = make_alert(db, "f1", "checkout OOMKilled", "high")
    make_alert(db, "f2", "disk pressure", "critical", ns="infra")
    make_alert(db, "f3", "old noise", "low", status="resolved")
    r = await alert_summary.summarize_alerts(S, FakeEmbedder(), lambda n: scripted([reply(a)]))
    assert r.stats["total"] == 2 and r.stats["by_severity"] == {"high": 1, "critical": 1} and r.stats["namespaces"] == 2
    assert r.summary and r.summary.issues[0].alert_id == a and r.alerts_shown == 2 and r.error is None
    call = db.execute("SELECT kind, outcome FROM ai_calls").fetchone()
    assert call["kind"] == "alert_summary" and call["outcome"] == "ok"


@pytest.mark.asyncio
async def test_only_read_only_commands_survive(db):
    a = make_alert(db, "f1", "checkout OOMKilled")
    r = await alert_summary.summarize_alerts(S, None, lambda n: scripted([reply(a)]))
    assert r.summary.commands == ["kubectl get pods -n shop"]


@pytest.mark.asyncio
async def test_an_invented_alert_number_is_sent_back_and_fixed(db):
    a = make_alert(db, "f1", "checkout OOMKilled")
    model = scripted([reply(9999), reply(a)])
    r = await alert_summary.summarize_alerts(S, None, lambda n: model)
    assert model.calls["n"] == 2 and r.summary.alert_ids() == {a}


@pytest.mark.asyncio
async def test_a_model_that_keeps_inventing_falls_back_to_counts_only(db):
    make_alert(db, "f1", "checkout OOMKilled")
    r = await alert_summary.summarize_alerts(S, None, lambda n: scripted([reply(9999)]))
    assert r.summary is None and r.error and r.stats["total"] == 1, "the page still gets its numbers"
    assert db.execute("SELECT outcome FROM ai_calls").fetchone()["outcome"] in {"invalid_output", "error"}


@pytest.mark.asyncio
async def test_runbooks_must_come_from_the_store(db):
    a = make_alert(db, "f1", "checkout OOMKilled")
    model = scripted([reply(a, runbooks=["not-a-real-runbook"]), reply(a)])
    r = await alert_summary.summarize_alerts(S, FakeEmbedder(), lambda n: model)
    assert model.calls["n"] == 2 and r.summary.runbook_slugs() == set()


@pytest.mark.asyncio
async def test_secrets_in_alert_text_never_reach_the_model(db):
    a = make_alert(db, "f1", "upstream rejected token", summary=f"saw {SEEDED['github-token']} in a log")
    seen: list = []
    await alert_summary.summarize_alerts(S, None, lambda n: scripted([reply(a)], seen))
    sent = "\n".join(str(m) for msgs in seen for m in msgs)
    assert SEEDED["github-token"] not in sent and "<data>" in sent


@pytest.mark.asyncio
async def test_no_alerts_means_no_model_call(db):
    model = scripted([reply(1)])
    r = await alert_summary.summarize_alerts(S, None, lambda n: model)
    assert r.summary is None and r.stats["total"] == 0 and model.calls["n"] == 0


def test_the_agent_has_no_tools_so_injected_text_cannot_act():
    agent = alert_summary.build_agent(scripted([reply(1)]), output_mode="tool")
    names = {t for ts in agent.toolsets for t in getattr(ts, "tools", {})}
    assert names <= {"final_result"} or names == set()
    assert AlertSummary.model_config["extra"] == "forbid"


def test_how_often_an_alert_was_raised_is_not_labelled_as_a_count_of_things():
    """A model once read count=165 as 165 pods; the field is named for what it is."""
    import datetime as dt

    alert = {"id": 7, "title": "t", "severity": "high", "status": "open", "source": "agent", "namespace": "calico-system", "workload": None,
             "summary": None, "count": 165, "last_seen": dt.datetime(2026, 12, 11, 12, 0), "threat": []}
    stats = {"total": 1, "by_severity": {"high": 1}, "new_24h": 0, "namespaces": 1}
    text = alert_summary.render([alert], stats, [])
    assert "seen_times=165" in text and "count=165" not in text
