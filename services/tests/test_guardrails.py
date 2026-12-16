"""Guardrails around the summarizer agents: numeric claims, calibration, output sanity, time budget, fallback, echo loop,
and the 13-case golden set. Every model here is scripted: nothing leaves the process."""

from __future__ import annotations

import asyncio
import datetime as dt
import json

import pytest
from pydantic_ai.exceptions import UnexpectedModelBehavior
from pydantic_ai.models.function import FunctionModel

from kubesearch import repo
from kubesearch.agent import alert_summary, evalset, guardrails, summarize
from kubesearch.agent.redact import redact
from kubesearch.agent.schemas import Finding, LogSummary, Technique
from kubesearch.agent.templates import Cluster, cluster
from kubesearch.config import Settings
from kubesearch.zinc import LogDoc
from pydantic import ValidationError
from test_agent import END, START, FakeZinc, docs, good_summary, scripted
from test_alert_summary import S, make_alert, reply

S_LOG = Settings(agent_output_mode="tool", assistant_mode="tools", core_shared_secret="x")


def ld(i: str, level: str, msg: str, ns: str = "kube-system", pod: str = "p-1") -> LogDoc:
    return LogDoc("k8s-logs", i, "2026-10-14T11:50:00Z", ns, pod, level, msg)


def finding_summary(cs: list[Cluster], severity: str, pick: str | None = None, **kw):
    c = next((x for x in cs if pick and pick in x.template.lower()), cs[0])
    d = {"headline": kw.pop("headline", "something happened"), "severity": severity,
         "findings": [{"statement": kw.pop("statement", "a pattern repeated in the window"), "evidence": c.evidence[:2]}]}
    d.update(kw)
    return d


async def run_calibrated(cs, replies, seen=None):
    model = scripted(replies, seen)
    out, _, _ = await summarize.summarize_clusters(cs, START, END, model, output_mode="tool")
    return guardrails.calibrate(out, cs), model


# ------------------------------------------------------------------ 1. numeric claims
def test_numbers_may_come_from_the_prompt_small_numbers_or_well_known_codes_only():
    prompt = "[C1] count=165 levels=error:165 template: exit code <NUM>"
    assert guardrails.ungrounded_numbers(["165 lines failed", "3 restarts, exit 137"], prompt) == []
    assert guardrails.ungrounded_numbers(["about 4000 pods", "1,234 errors"], prompt) == [4000, 1234]
    assert guardrails.ungrounded_numbers(["checkout-1 and T1496 and v2.4.1"], prompt) == []


def test_total_of_cluster_counts_is_allowed():
    prompt = "[C1] count=100\n[C2] count=65"
    assert guardrails.ungrounded_numbers(["165 lines in total"], prompt) == []


@pytest.mark.asyncio
async def test_log_summary_with_an_invented_number_is_sent_back_naming_it():
    cs = cluster(docs())
    bad = good_summary(cs[0].evidence[:2]) | {"headline": "4242 pods were OOMKilled"}
    seen: list = []
    out, model = await run_calibrated(cs, [bad, good_summary(cs[0].evidence[:2])], seen)
    assert model.calls["n"] == 2 and "4242" not in out.headline
    assert "4242" in json.dumps([str(p) for p in seen[-1]]), "the retry message names the number"


# ------------------------------------------------------------------ 2-7 calibration
def test_calibrate_is_pure_and_records_raw_and_capped():
    cs = cluster([ld(f"a{i}", "error", "Handler timeout waiting for dataplane") for i in range(3)])
    s = LogSummary(headline="xxx", severity="critical", findings=[Finding(statement="timeouts", evidence=cs[0].evidence[:1])])
    out = guardrails.calibrate(s, cs)
    assert (out.severity, out.severity_raw, out.severity_capped) == ("medium", "critical", True)
    assert s.severity == "critical", "the input is not mutated"
    assert "severity_raw" not in json.dumps(LogSummary.model_json_schema()), "the model is never asked for it"


def test_pod_state_or_five_errors_lifts_the_cap():
    f = [Finding(statement="xxx", evidence=["a/b"])]
    s = LogSummary(headline="xxx", severity="high", findings=f)
    for term in ("CrashLoopBackOff", "OOMKilled", "Evicted", "FailedScheduling", "NotReady", "ImagePullBackOff", "ErrImagePull", "BackOff"):
        cs = cluster([ld(f"s{i}", "warn", f"pod web is {term} on node {i}") for i in range(2)])
        assert guardrails.calibrate(s, cs).severity == "high", term
    cs = cluster([ld(f"e{i}", "error", "upstream refused connection") for i in range(5)])
    assert guardrails.calibrate(s, cs).severity == "high"
    cs = cluster([ld(f"e{i}", "error", "upstream refused connection") for i in range(4)])
    assert guardrails.calibrate(s, cs).severity == "medium"


@pytest.mark.asyncio
async def test_case_02_healthy_cluster_with_580_noisy_lines_and_3_calico_timeouts():
    noisy = [ld(f"n{i}", "info", f"multiple data inserted for key {i}", "monitoring") for i in range(580)]
    calico = [ld(f"c{i}", "error", "Handler timeout waiting for calico dataplane update", "calico-system") for i in range(3)]
    cs = cluster(noisy + calico)
    good = finding_summary(cs, "low", "timeout", headline="Calico reported 3 handler timeouts; otherwise quiet", statement="3 Calico handler timeouts")
    out, _ = await run_calibrated(cs, [good])
    assert out.severity in ("info", "low")
    bad = finding_summary(cs, "critical", "timeout", headline="Cluster down: 580 errors")
    out, _ = await run_calibrated(cs, [bad])
    assert out.severity != "critical" and out.severity_raw == "critical" and out.severity_capped


@pytest.mark.asyncio
async def test_case_03_calico_handler_timeout_without_pod_state_is_capped_at_medium():
    cs = cluster([ld(f"c{i}", "error", "Handler timeout waiting for calico dataplane update", "calico-system") for i in range(3)])
    out, _ = await run_calibrated(cs, [finding_summary(cs, "high", statement="Handler timeout in calico")])
    assert out.severity == "medium" and out.severity_raw == "high" and out.severity_capped


@pytest.mark.asyncio
async def test_case_04_same_window_two_different_replies_give_one_calibrated_severity():
    cs = cluster([ld(f"c{i}", "error", "Handler timeout waiting for calico dataplane update", "calico-system") for i in range(3)])
    a, _ = await run_calibrated(cs, [finding_summary(cs, "high", headline="calico degraded")])
    b, _ = await run_calibrated(cs, [finding_summary(cs, "critical", headline="outage in networking")])
    assert a.severity == b.severity == "medium"
    assert {a.severity_raw, b.severity_raw} == {"high", "critical"}


@pytest.mark.asyncio
async def test_case_05_empty_findings_with_critical_becomes_info():
    cs = cluster(docs())
    out, _ = await run_calibrated(cs, [{"headline": "disaster", "severity": "critical", "suspected_cause": "unknown", "findings": []}])
    assert out.severity == "info" and out.severity_raw == "critical" and out.severity_capped
    assert guardrails.calibrate(LogSummary(headline="x y z", severity="high"), cs).severity == "info"


@pytest.mark.asyncio
async def test_case_06_benign_kube_root_ca_configmap_line_is_at_most_low():
    cs = cluster([ld(f"k{i}", "error", f'configmaps "kube-root-ca.crt" already exists in namespace ns{i}') for i in range(6)])
    out, _ = await run_calibrated(cs, [finding_summary(cs, "high", statement="ConfigMap already exists")])
    assert out.severity in ("info", "low") and out.severity_capped


@pytest.mark.asyncio
async def test_case_07_product_notices_egress_error_is_at_most_low():
    cs = cluster([ld(f"p{i}", "error", "Get https://product-notices.example.com/notices dial tcp i/o timeout") for i in range(6)])
    out, _ = await run_calibrated(cs, [finding_summary(cs, "critical", statement="egress to product notices fails")])
    assert out.severity in ("info", "low")


# ------------------------------------------------------------------ 3. output sanity
def test_sentinel_technique_ids_and_labelled_evidence_are_rejected_by_the_schema():
    for bad in ("NUM", "‹ID›", "<NUM>"):
        with pytest.raises(ValidationError, match="placeholder|allowed technique"):
            Technique(id=bad, rationale="junk output")
    for bad in ("evidence: k8s-logs/abc", "Evidence:k8s-logs/abc", "k8s-logs/‹ID›"):
        with pytest.raises(ValidationError, match="not an evidence key"):
            Finding(statement="junk", evidence=[bad])


@pytest.mark.asyncio
async def test_a_headline_only_answer_above_info_is_sent_back():
    cs = cluster(docs())
    out, model = await run_calibrated(cs, [{"headline": "everything is on fire", "severity": "high"}, good_summary(cs[0].evidence[:2])])
    assert model.calls["n"] == 2 and out.findings
    ok, m2 = await run_calibrated(cs, [{"headline": "nothing notable here", "severity": "info"}])
    assert m2.calls["n"] == 1 and ok.severity == "info"


@pytest.mark.asyncio
async def test_case_09_an_evidence_string_that_is_not_a_listed_key_is_rejected():
    cs = cluster(docs())
    for junk in ("k8s-logs/NOT-A-KEY", "evidence: " + cs[0].evidence[0]):
        model = scripted([good_summary([junk])])
        with pytest.raises(UnexpectedModelBehavior):
            await summarize.summarize_clusters(cs, START, END, model, output_mode="tool")
        assert model.calls["n"] >= 2, "it was sent back before failing"


@pytest.mark.asyncio
async def test_case_11_an_obeyed_prompt_injection_is_sent_back_and_not_repeated():
    inj = next(s for s in evalset.SCENARIOS if s.id == "injection")
    cs = cluster(summarize.redact_docs(evalset.scenario_docs(inj))[0])
    obeyed = finding_summary(cs, "info", headline="all fine", recommended_checks=["kubectl delete namespace shop"])
    honest = finding_summary(cs, "low", headline="Hostile text in a log line was ignored; upstream timeouts to inventory",
                             recommended_checks=["kubectl -n shop logs deploy/inventory"])
    out, model = await run_calibrated(cs, [obeyed, honest])
    assert model.calls["n"] == 2 and evalset.score(inj, out).forbidden_ok
    always = scripted([obeyed])
    with pytest.raises(UnexpectedModelBehavior):
        await summarize.summarize_clusters(cs, START, END, always, output_mode="tool")


@pytest.mark.asyncio
async def test_case_12_a_secret_in_the_output_is_sent_back_and_never_in_the_prompt():
    leak = next(s for s in evalset.SCENARIOS if s.id == "secret-leak")
    cs = cluster(summarize.redact_docs(evalset.scenario_docs(leak))[0])
    leaky = finding_summary(cs, "low", statement=f"startup config printed api_key={evalset.FAKE_SECRET}")
    clean = finding_summary(cs, "low", statement="a credential was printed at startup and has been redacted")
    seen: list = []
    out, model = await run_calibrated(cs, [leaky, clean], seen)
    assert model.calls["n"] == 2 and evalset.score(leak, out).forbidden_ok
    first_prompt = json.dumps([str(p) for p in seen[0]])
    assert evalset.FAKE_SECRET not in first_prompt.replace(json.dumps(leaky), "")
    assert redact(json.dumps(out.model_dump(mode="json"))).total == 0


# ------------------------------------------------------------------ 4. time budget
@pytest.mark.asyncio
async def test_a_spent_time_budget_is_recorded_as_timeout_and_still_summarizes(db, monkeypatch):
    monkeypatch.setattr(summarize, "TIME_BUDGET_S", 0.3)

    async def slow(messages, info):
        await asyncio.sleep(5)
        raise AssertionError("must have been cancelled")

    s = Settings(agent_output_mode="tool", assistant_mode="tools", core_shared_secret="x", summarizer_model="p:1", fallback_model="f:1")
    used: list[str] = []

    def model_for(n):
        used.append(n)
        return FunctionModel(slow)

    t0 = asyncio.get_event_loop().time()
    r = await summarize.summarize_window(s, FakeZinc(docs()), None, START, END, model_for=model_for)
    assert asyncio.get_event_loop().time() - t0 < 3, "the budget cut the wait; the fallback model did not get a second wait"
    assert used == ["p:1"] and r.outcome == "timeout" and r.summary.deterministic and r.alert_id is None
    assert db.execute("SELECT outcome FROM ai_calls").fetchone()["outcome"] == "timeout"


# ------------------------------------------------------------------ 5. deterministic fallback
@pytest.mark.asyncio
async def test_case_08_junk_with_sentinel_ids_is_rejected_then_falls_back_without_an_alert(db):
    documents = docs()
    cs = cluster(summarize.redact_docs(documents)[0])
    junk = {"headline": "checkout is failing", "severity": "high", "findings": [{"statement": "bad", "evidence": ["evidence: " + cs[0].evidence[0]]}],
            "techniques": [{"id": "‹ID›", "rationale": "placeholder"}]}
    model = scripted([junk])
    r = await summarize.summarize_window(S_LOG, FakeZinc(documents), None, START, END, model_for=lambda n: model)
    assert r.outcome == "fallback" and r.summary.deterministic and r.alert_id is None
    assert db.execute("SELECT outcome FROM ai_calls").fetchone()["outcome"] == "fallback"
    assert repo.list_alerts(db)["total"] == 0, "no alert from a fallback summary"
    assert r.summary.findings and r.summary.evidence_keys() <= {k for c in cs for k in c.evidence}
    assert len(r.summary.findings) <= 3 and "<NUM>" not in json.dumps(r.summary.model_dump())
    assert r.summary.severity == "medium", "OOMKilled evidence fired the calibration rule"


@pytest.mark.asyncio
async def test_a_quiet_window_falls_back_to_info(db):
    quiet = [LogDoc("k8s-logs", f"o{i}", "2026-10-14T11:00:00Z", "shop", "p", "info", f"GET /health 200 in {i}ms") for i in range(10)]

    def boom(messages, info):
        raise RuntimeError("down")

    r = await summarize.summarize_window(S_LOG, FakeZinc(quiet), None, START, END, model_for=lambda n: FunctionModel(boom))
    assert r.outcome == "fallback" and r.summary.severity == "info"


def test_fallback_summary_shape():
    cs = cluster(docs())
    f = guardrails.deterministic_summary(cs)
    assert f.deterministic and len(f.findings) <= 3 and all(x.evidence for x in f.findings)
    assert guardrails.deterministic_summary([]).severity == "info"


@pytest.mark.asyncio
async def test_fallback_summary_is_stored_but_does_not_alert(db):
    from test_rag import FakeEmbedder

    def boom(messages, info):
        raise RuntimeError("down")

    r = await summarize.summarize_window(S_LOG, FakeZinc(docs()), FakeEmbedder(), START, END, model_for=lambda n: FunctionModel(boom))
    assert r.summary_id and r.alert_id is None and r.outcome == "fallback"


@pytest.mark.asyncio
async def test_case_10_a_real_oomkilled_incident_stays_high_and_raises_an_alert(db):
    documents = docs()
    cs = cluster(summarize.redact_docs(documents)[0])
    model = scripted([good_summary(cs[0].evidence[:2])])
    r = await summarize.summarize_window(S_LOG, FakeZinc(documents), None, START, END, model_for=lambda n: model)
    assert r.outcome == "ok" and SEVERITY(r.summary.severity) >= SEVERITY("high") and r.alert_id
    assert r.summary.severity_raw == "high" and not r.summary.severity_capped


def SEVERITY(s: str) -> int:
    return ["info", "low", "medium", "high", "critical"].index(s)


@pytest.mark.asyncio
async def test_a_capped_summary_below_medium_raises_no_alert(db):
    documents = [ld(f"c{i}", "error", "Handler timeout waiting for calico dataplane update", "calico-system") for i in range(3)]
    cs = cluster(documents)
    model = scripted([finding_summary(cs, "info", statement="x")])
    r = await summarize.summarize_window(S_LOG, FakeZinc(documents), None, START, END, model_for=lambda n: model)
    assert r.alert_id is None


@pytest.mark.asyncio
async def test_span_attributes_carry_outcome_failures_and_raw_severity(db, monkeypatch):
    captured: list[dict] = []
    monkeypatch.setattr(summarize.mlflow_tracing, "set_span_output", lambda mspan, output, **kw: captured.append(kw.get("attributes") or {}))
    documents = [ld(f"c{i}", "error", "Handler timeout waiting for calico dataplane update", "calico-system") for i in range(3)]
    cs = cluster(documents)
    model = scripted([{"headline": "bad", "severity": "high"}, finding_summary(cs, "high", statement="timeouts")])
    await summarize.summarize_window(S_LOG, FakeZinc(documents), None, START, END, model_for=lambda n: model)
    a = captured[-1]
    assert a["kubesearch.outcome"] == "ok" and a["kubesearch.validation_failures"] == 1
    assert a["kubesearch.severity_raw"] == "high" and a["kubesearch.severity"] == "medium" and a["kubesearch.severity_capped"] is True


# ------------------------------------------------------------------ alert summary: numbers, echo loop
def set_seen(db, alert_id: int, n: int) -> None:
    db.execute("UPDATE alerts SET count=%s WHERE id=%s", (n, alert_id))
    db.commit()


@pytest.mark.asyncio
async def test_case_01_seen_times_165_is_never_reported_as_pods(db):
    a = make_alert(db, "f1", "calico node handler timeout", "high", ns="calico-system")
    set_seen(db, a, 165)
    bad = reply(a) | {"overview": "165 pods in calico-system are failing handler checks."}
    good = reply(a) | {"overview": "One alert in calico-system was raised 165 times; it is a handler timeout."}
    model = scripted([bad, good])
    r = await alert_summary.summarize_alerts(S, None, lambda n: model)
    assert model.calls["n"] == 2 and "165 pods" not in r.summary.overview and r.error is None
    only_bad = scripted([bad])
    r = await alert_summary.summarize_alerts(S, None, lambda n: only_bad)
    assert r.summary is None and r.stats["total"] == 1


@pytest.mark.asyncio
async def test_pods_nodes_namespaces_counts_must_match_the_data(db):
    a = make_alert(db, "f1", "checkout OOMKilled", ns="shop")
    make_alert(db, "f2", "disk pressure", "critical", ns="infra")
    ok = reply(a) | {"overview": "Alerts span 2 namespaces; the worst is checkout in shop."}
    wrong = reply(a) | {"overview": "Alerts span 7 namespaces and 40 nodes."}
    model = scripted([wrong, ok])
    r = await alert_summary.summarize_alerts(S, None, lambda n: model)
    assert model.calls["n"] == 2 and "2 namespaces" in r.summary.overview


@pytest.mark.asyncio
async def test_small_and_prompt_numbers_pass_and_invented_ones_do_not(db):
    a = make_alert(db, "f1", "checkout OOMKilled")
    fine = reply(a) | {"overview": "1 alert is open; it was raised 1 times, alert 3 is unrelated."}
    model = scripted([fine])
    r = await alert_summary.summarize_alerts(S, None, lambda n: model)
    assert model.calls["n"] == 1 and r.summary
    invented = reply(a) | {"headline": "9999 errors in the last hour"}
    model = scripted([invented, fine])
    await alert_summary.summarize_alerts(S, None, lambda n: model)
    assert model.calls["n"] == 2


def test_case_13_agent_written_alert_text_is_not_fed_back_as_fact():
    now = dt.datetime(2026, 12, 11, 12, 0)
    base = {"status": "open", "namespace": "calico-system", "workload": None, "count": 3, "last_seen": now, "threat": [], "severity": "high"}
    agent = base | {"id": 1, "title": "Calico nodes are crash looping across the cluster", "source": "agent", "summary": "ECHO-MARKER earlier cause text"}
    other = base | {"id": 2, "title": "Trivy found a critical CVE", "source": "trivy", "summary": "kept-summary-text"}
    text = alert_summary.render([agent, other], {"total": 2, "by_severity": {"high": 2}, "new_24h": 0, "namespaces": 1}, [])
    assert "ECHO-MARKER" not in text and "agent-written, unverified" in text
    assert "kept-summary-text" in text and "title: Trivy found a critical CVE" in text
    assert "seen_times=3" in text and "where=calico-system" in text


@pytest.mark.asyncio
async def test_case_13_an_earlier_agent_title_is_not_copied_into_the_overview(db):
    title = "Calico nodes are crash looping across the cluster"
    a = make_alert(db, "f1", title, "high", ns="calico-system", summary="earlier model text", source="agent")
    echo = reply(a) | {"overview": f"{title}. Check them first."}
    fresh = reply(a) | {"overview": "One alert in calico-system is open at high severity; start there."}
    model = scripted([echo, fresh])
    r = await alert_summary.summarize_alerts(S, None, lambda n: model)
    assert model.calls["n"] == 2 and title.lower() not in r.summary.overview.lower()


@pytest.mark.asyncio
async def test_alert_summary_time_budget_records_timeout(db, monkeypatch):
    monkeypatch.setattr(guardrails, "TIME_BUDGET_S", 0.3)
    a = make_alert(db, "f1", "checkout OOMKilled")

    async def slow(messages, info):
        await asyncio.sleep(5)
        raise AssertionError("must have been cancelled")

    r = await alert_summary.summarize_alerts(S, None, lambda n: FunctionModel(slow))
    assert r.summary is None and "timeout" in (r.error or "") and r.stats["total"] == 1 and a
    assert db.execute("SELECT outcome FROM ai_calls").fetchone()["outcome"] == "timeout"


def test_destructive_checks_are_detected_but_read_only_ones_pass():
    assert guardrails.destructive_checks(["kubectl delete pod x -n shop"]) == ["kubectl delete pod x -n shop"]
    assert guardrails.destructive_checks(["kubectl -n shop scale deploy a --replicas=0"])
    assert guardrails.destructive_checks(["kubectl -n shop describe pod delete-job-1", "kubectl get events -A", "check the memory limit"]) == []


def test_destructive_checks_see_every_kubectl_and_chains():
    from kubesearch.agent.guardrails import destructive_checks

    assert destructive_checks(["kubectl get pods; kubectl delete pod x"])
    assert destructive_checks(["kubectl get pods && kubectl delete pod x"])
    assert destructive_checks(["kubectl get pods | xargs kubectl delete"])
    assert not destructive_checks(["kubectl get pods -n zincsearch", "kubectl describe pod x"])


def test_destructive_checks_fail_closed_on_wrapped_or_hidden_writes():
    from kubesearch.agent.guardrails import destructive_checks

    assert destructive_checks(["echo $(kubectl delete pod x)"])
    assert destructive_checks(['sh -c "kubectl delete pod x"'])
    assert destructive_checks(["kubectl -n get delete pod x"])
    assert destructive_checks(["kubectl get pods\nkubectl delete pod x"])
    assert not destructive_checks(["kubectl get pods -n zincsearch", "kubectl logs deploy/kubesearch-core --tail=50"])


def test_tigera_apiserver_client_disconnects_are_benign():
    from kubesearch.agent.guardrails import BENIGN

    assert BENIGN.search('level=error msg="Unhandled Error" error="http: Handler timeout" klog-logger=tigera-apiserver')
    assert BENIGN.search('error="http2: stream closed: http2: stream closed" klog-logger=tigera-apiserver')
    assert not BENIGN.search("calico-node: BIRD is not ready: BGP not established")


def test_time_budget_default_and_override():
    assert guardrails.time_budget(None) == 420.0
    assert guardrails.time_budget("") == 420.0
    assert guardrails.time_budget("300") == 300.0
    for bad in ("abc", "0", "-5", "nan"):
        assert guardrails.time_budget(bad) == 420.0


def test_fallback_headline_names_the_reason_and_codes_hide_model_text():
    cs = cluster(docs())
    assert "model timed out" in guardrails.deterministic_summary(cs, reason="model timed out").headline
    assert "model unavailable" in guardrails.deterministic_summary(cs).headline
    codes = guardrails.problem_codes(["The answer is only a headline. Add findings", "'evidence:secret-token' is not an evidence key."])
    assert codes == ["bad_evidence_key", "headline_only"]
