from __future__ import annotations

from kubesearch import alert_hygiene as h
from kubesearch import repo
from kubesearch.models import AlertIn


def add(db, fp, title, severity="high", ns="calico-system", source="agent", count=1, age_h=0):
    aid, _ = repo.upsert_alert(db, AlertIn(fingerprint=fp, title=title, severity=severity, source=source, namespace=ns), "test")
    db.execute("UPDATE alerts SET count=%s, last_seen=now() - make_interval(hours => %s), first_seen=now() - make_interval(hours => %s) WHERE id=%s",
               (count, age_h, age_h + 1, aid))
    db.commit()
    return aid


def status(db, aid):
    return db.execute("SELECT status FROM alerts WHERE id=%s", (aid,)).fetchone()["status"]


def test_the_key_ignores_case_and_punctuation_but_not_the_namespace():
    assert h.issue_key("a", "Critical Error in Calico System!") == h.issue_key("a", "critical  error in calico system")
    assert h.issue_key("a", "x") != h.issue_key("b", "x")


def test_duplicates_fold_into_the_newest_with_summed_counts_and_the_highest_severity(db):
    old = add(db, "x1", "Critical Error in Calico System", "medium", count=2, age_h=5)
    new = add(db, "x2", "critical error in calico system.", "critical", count=3, age_h=1)
    other = add(db, "x3", "Disk pressure", "high")
    out = h.merge_duplicates(db)
    db.commit()
    assert out["merged"] == 1
    assert status(db, old) == "resolved" and status(db, new) == "open" and status(db, other) == "open"
    r = db.execute("SELECT count, severity, fingerprint FROM alerts WHERE id=%s", (new,)).fetchone()
    assert r["count"] == 5 and r["severity"] == "critical" and r["fingerprint"] == h.issue_key("calico-system", "critical error in calico system.")
    assert db.execute("SELECT count(*) AS n FROM audit_log WHERE action='alert.merge'").fetchone()["n"] == 1


def test_merging_and_expiring_notify_nobody(db):
    add(db, "y1", "Same issue", age_h=60)
    add(db, "y2", "Same issue", age_h=70)
    before = db.execute("SELECT count(*) AS n FROM notifications").fetchone()["n"]
    h.tidy(db)
    db.commit()
    assert db.execute("SELECT count(*) AS n FROM notifications").fetchone()["n"] == before


def test_only_agent_alerts_older_than_48_hours_expire(db):
    stale = add(db, "z1", "Stale", age_h=49)
    fresh = add(db, "z2", "Fresh", age_h=47)
    scanner = add(db, "z3", "Scanner finding", source="k8sgpt", age_h=500)
    assert h.resolve_stale(db) == 1
    db.commit()
    assert (status(db, stale), status(db, fresh), status(db, scanner)) == ("resolved", "open", "open")


def test_the_next_pass_lands_on_the_merged_alert(db):
    a = add(db, "w1", "Critical Error in Calico System", count=1)
    h.merge_duplicates(db)
    db.commit()
    aid, inserted = repo.upsert_alert(db, AlertIn(fingerprint=h.issue_key("calico-system", "Critical Error in Calico System"), title="Critical Error in Calico System",
                                                  severity="high", source="agent", namespace="calico-system"), "test")
    assert aid == a and not inserted


def test_headlines_in_other_scripts_do_not_collapse_into_one_issue():
    assert h.issue_key("a", "Ошибка сети") != h.issue_key("a", "Сбой диска")
    assert h.issue_key("a", "!!!") != h.issue_key("a", "???")
    assert h.issue_key("a", "ＡＢＣ error") == h.issue_key("a", "abc error")


def test_a_merge_never_hides_an_open_alert_behind_an_acknowledged_one_and_keeps_all_evidence(db):
    newer = add(db, "m1", "Same issue", age_h=1)
    older = add(db, "m2", "same issue", age_h=2)
    repo.set_alert_status(db, newer, "acknowledged", "test")
    db.execute("UPDATE alerts SET evidence='[{\"key\": \"a\"}]', threat='[{\"id\": \"T1\"}]' WHERE id=%s", (newer,))
    db.execute("UPDATE alerts SET evidence='[{\"key\": \"a\"}, {\"key\": \"b\"}]' WHERE id=%s", (older,))
    db.commit()
    h.merge_duplicates(db)
    db.commit()
    r = db.execute("SELECT status, evidence, threat FROM alerts WHERE id=%s", (newer,)).fetchone()
    assert r["status"] == "open" and r["evidence"] == [{"key": "a"}, {"key": "b"}] and r["threat"] == [{"id": "T1"}]


def test_v1_alerts_resolved_by_hygiene(db):
    old_k = add(db, "k8sgpt:0123abcd", "Pod shop/x-1: OOMKilled", source="k8sgpt")
    new_k = add(db, "k8sgpt:v2:0123abcd", "Pod shop/x-1: OOMKilled", source="k8sgpt")
    old_c = add(db, "cosign:unsigned:registry.example/cart:2", "Unsigned", source="cosign")
    new_c = add(db, "cosign:unsigned:registry.example/cart|", "Unsigned", source="cosign")
    agent = add(db, "agent:keep", "Agent alert")
    before = db.execute("SELECT count(*) AS n FROM notifications").fetchone()["n"]
    out = h.tidy(db)
    db.commit()
    assert out["retired_v1"] == 2
    assert (status(db, old_k), status(db, old_c)) == ("resolved", "resolved")
    assert (status(db, new_k), status(db, new_c), status(db, agent)) == ("open", "open", "open")
    assert db.execute("SELECT count(*) AS n FROM notifications").fetchone()["n"] == before
    rows = db.execute("SELECT detail FROM audit_log WHERE action='alert.status'").fetchall()
    assert len(rows) == 2 and all(r["detail"]["reason"] == "fingerprint scheme changed" for r in rows)
