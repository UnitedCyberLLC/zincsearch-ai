"""Ask answers questions about findings, vulnerabilities and k8sgpt from the same data as the console pages."""

from kubesearch.agent import assistant, facts


def vuln(db, fp, sev="critical", fixed="", vid="CVE-2026-1111", status="open"):
    db.execute("INSERT INTO findings (fingerprint, scanner, kind, target, component, version, vuln_id, severity, fixed_version, title, status, source) "
               "VALUES (%s,'trivy','vulnerability','localhost:32000/shop@sha256:" + "a" * 64 + "','openssl','3.0',%s,%s,%s,'t',%s,'ingest')",
               (fp, vid, sev, fixed, status))
    db.commit()


def test_topic_words_trigger_the_summary_facts():
    for q in ("how many critical vulnerabilities do we have?", "what is the k8sgpt status", "which images can be patched", "summary of cluster health"):
        assert facts.wants_facts(q), q
    assert not facts.wants_facts("why is checkout-api restarting")


def test_a_vulnerability_question_gets_citable_facts_instead_of_nothing(db):
    vuln(db, "a", fixed="3.0.1"); vuln(db, "b", sev="high", vid="CVE-2026-2222")
    out = facts.gather_facts(db, "how many critical vulnerabilities do we have?", ["critical", "vulnerabilities"])
    keys = [f["key"] for f in out]
    assert "fact/security" in keys and "fact/status" in keys
    assert "2 open" in next(f["text"] for f in out if f["key"] == "fact/status")


def test_a_named_cve_returns_that_finding_with_its_fix(db):
    vuln(db, "a", fixed="3.0.1")
    out = facts.gather_facts(db, "is CVE-2026-1111 fixed?", ["cve-2026-1111"])
    f = next(f for f in out if f["key"].startswith("finding/"))
    assert "CVE-2026-1111" in f["text"] and "fixed in 3.0.1" in f["text"]


def test_facts_make_the_context_non_empty_and_their_keys_citable(db):
    ctx = assistant.Context(facts=[{"key": "fact/security", "text": "There are 2 critical."}])
    assert not ctx.empty() and "fact/security" in ctx.keys
    assert "[fact fact/security] There are 2 critical." in assistant.render_context(ctx)
    out = assistant.Answer(text="Two, see fact/security.", evidence=["fact: fact/security"])
    fixed = assistant.canonical_citations(out, ctx.keys, ctx.slugs)
    assert fixed.evidence == ["fact/security"]


def test_a_question_about_nothing_known_stays_empty(db):
    assert facts.gather_facts(db, "why is checkout-api restarting", ["checkout-api"]) == []
