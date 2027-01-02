"""The plain-language CKS Summary lines and the summarizer guardrail that drops unsafe checks."""

from datetime import datetime, timedelta, timezone

from kubesearch import briefing
from kubesearch.agent import guardrails
from kubesearch.agent.schemas import Finding, LogSummary

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


RISK = {"total": 1277, "soon": 3, "forensic": 1, "overdue": 1, "d60": 669, "upgrade": 604, "unassessed": 0, "public": 0,
        "top": {"cve": "CVE-2026-48710", "component": "starlette", "image": "kubesearch-keep-api", "due": "2026-09-16", "overdue": True,
                "kev": True, "automatable": "yes", "exposed": False}}


def test_security_sentences_lead_with_what_is_due_not_with_how_many_are_open():
    out = briefing.security_sentences(RISK)
    text = " ".join(out)
    assert out[0] == "3 vulnerabilities must be fixed within 14 days under CISA BOD 26-04; 1 is already past due."
    assert "1 finding needs forensic triage first" in text
    assert "Start with CVE-2026-48710 in starlette (kubesearch-keep-api): in CISA's Known Exploited Vulnerabilities list, an attacker can automate it; due 2026-09-16 and late." in text
    assert "No image is declared public, so every deadline assumes internal exposure" in text
    assert "669 more are due within 60 days and 604 can wait for the next system upgrade. Severity labels and CVE counts do not set these dates." in text
    assert "1277" not in text and "critical or high" not in text, "the open count and severity labels must not drive the summary"


def test_security_sentences_when_nothing_is_due_nothing_is_open_or_exposure_is_declared():
    assert briefing.security_sentences({"total": 0}) == ["No vulnerabilities are open right now."]
    calm = {**RISK, "soon": 0, "forensic": 0, "overdue": 0, "top": None, "public": 2, "unassessed": 4}
    out = briefing.security_sentences(calm)
    assert out[0] == "Nothing is due within 14 days under CISA BOD 26-04."
    assert not any("declared public" in x for x in out) and any("4 findings could not be assessed yet" in x for x in out)


def test_radar_sentence_counts_severities_kinds_and_says_when_it_is_stale():
    fresh = {"severity": {"high": 1, "medium": 17, "low": 19}, "kinds": [("Pod", 20), ("Service", 10)], "last_seen": NOW - timedelta(minutes=10)}
    line = briefing.radar_sentences(fresh, NOW)[0]
    assert "37 open problems: 1 high, 17 medium, 19 low." in line and "Most are pod (20) and service (10) checks." in line
    assert "Nothing is high or critical" not in line, "a high problem is counted, so the sentence must not say there is none"
    calm = dict(fresh, severity={"medium": 3}, kinds=[("Pod", 3)])
    assert "Nothing is high or critical. Most are pod (3) checks." in briefing.radar_sentences(calm, NOW)[0]
    worse = dict(fresh, top=[("Service/shop/web", "Service has no endpoints")])
    assert "The most serious is: Service/shop/web: Service has no endpoints." in briefing.radar_sentences(worse, NOW)[0]
    assert "10 minutes ago" in line and "out of date" not in line
    stale = dict(fresh, last_seen=NOW - timedelta(hours=30))
    assert "older than usual" in briefing.radar_sentences(stale, NOW)[0]


def test_radar_sentence_when_it_never_reported_or_found_nothing():
    assert "has not reported" in briefing.radar_sentences({"last_seen": None}, NOW)[0]
    assert "found no open problems" in briefing.radar_sentences({"severity": {}, "kinds": [], "last_seen": NOW}, NOW)[0]


def test_plain_cleans_model_text_and_short_image_drops_registry_and_digest():
    assert briefing.plain("`payment-svc` is **failing** k8s-logs/abc123def ") == "payment-svc is failing."
    assert briefing.plain("the pods keep restarting") == "The pods keep restarting."
    assert briefing.plain("   ") == ""
    assert briefing.short_image("localhost:32000/kubesearch-keep-ui@sha256:" + "a" * 64) == "kubesearch-keep-ui"
    assert briefing.short_image("docker.io/library/caddy:2") == "caddy"


def _summary(checks):
    return LogSummary(headline="Checkout is failing", severity="high", findings=[Finding(statement="Pods restart", evidence=["k8s-logs/abc123"])],
                      recommended_checks=checks)


def test_placeholders_become_plain_words_so_no_angle_bracket_reaches_a_shell():
    kept, dropped = guardrails.without_chained_checks(_summary(["kubectl logs <pod-name> -n <namespace>"]))
    assert dropped == 0 and kept.recommended_checks == ["kubectl logs POD_NAME -n NAMESPACE"]
    assert guardrails.destructive_checks(kept.recommended_checks) == []
    # `<in> out` is a shell redirect (< in > out) that would overwrite the file "out": it must not survive as a redirect.
    redirect, _ = guardrails.without_chained_checks(_summary(["kubectl get pods <in> out"]))
    assert redirect.recommended_checks == ["kubectl get pods IN out"] and "<" not in redirect.recommended_checks[0]
    # the raw check, before rewriting, is still treated as unsafe
    assert guardrails.destructive_checks(["kubectl get pods <in> out", "kubectl get pods | xargs kubectl delete pod", "kubectl delete pod web-1",
                                          "kubectl get pods > /tmp/x"]) != []
    assert len(guardrails.destructive_checks(["kubectl get pods <in> out", "kubectl get pods > /tmp/x", "kubectl delete pod web-1"])) == 3
    # a stray bracket that is not a placeholder survives rewriting and the check is dropped
    stray, n = guardrails.without_chained_checks(_summary(["kubectl get pods <a>b>c", "kubectl get pods"]))
    assert n == 1 and stray.recommended_checks == ["kubectl get pods"]


def test_chained_read_only_checks_are_dropped_and_the_rest_of_the_answer_is_kept():
    out = _summary(["kubectl get pods -n shop", "kubectl get pods | grep web", "kubectl describe pod <pod>"])
    kept, dropped = guardrails.without_chained_checks(out)
    assert dropped == 1 and kept.recommended_checks == ["kubectl get pods -n shop", "kubectl describe pod POD"]
    assert kept.headline == out.headline and kept.findings == out.findings
    same, none = guardrails.without_chained_checks(_summary(["kubectl get pods"]))
    assert none == 0 and same.recommended_checks == ["kubectl get pods"]


def test_a_write_verb_is_never_dropped_so_the_answer_is_still_sent_back():
    out = _summary(["kubectl get pods", "kubectl delete namespace shop"])
    kept, dropped = guardrails.without_chained_checks(out)
    assert dropped == 0 and "kubectl delete namespace shop" in kept.recommended_checks
    assert guardrails.destructive_checks(kept.recommended_checks) == ["kubectl delete namespace shop"]
    chained_write = _summary(["kubectl get pods | xargs kubectl delete pod"])
    assert guardrails.without_chained_checks(chained_write)[1] == 0


def test_has_data_is_false_on_a_console_that_has_seen_nothing():
    assert not briefing.has_data({"risk": {}, "radar": {"last_seen": None}})
    assert briefing.has_data({"risk": {"total": 2}, "radar": {"last_seen": None}})
    assert briefing.has_data({"risk": {}, "radar": {"last_seen": NOW}})


def test_a_sentence_made_of_redaction_placeholders_is_dropped():
    assert briefing.plain("GET ‹› HTTP/‹NUM›.") == ""
    assert briefing.plain("Checkout restarts after an OOM kill.") == "Checkout restarts after an OOM kill."


def test_radar_titles_lose_their_pod_lists():
    raw = "Service has not ready endpoints, pods: [Pod/kubesearch-core-68cd644668-vfzfh], expected 1"
    assert briefing.tidy_detail(raw) == "Service has not ready endpoints"
    sev = {"severity": {"high": 1}, "kinds": [], "last_seen": NOW, "top": [("Service/zincsearch/core", raw)]}
    line = briefing.radar_sentences(sev, NOW)[0]
    assert "[Pod/" not in line and "expected 1" not in line and "Service has not ready endpoints" in line


def test_repeated_model_sentences_are_shown_once_whatever_their_capitals():
    rows = [{"text": "Multiple Errors and Warnings in Kubernetes Logs."}, {"text": "Multiple errors and warnings in Kubernetes logs."},
            {"text": "Calico restarts."}]
    assert [x["text"] for x in briefing.dedupe(rows)] == ["Multiple Errors and Warnings in Kubernetes Logs.", "Calico restarts."]
