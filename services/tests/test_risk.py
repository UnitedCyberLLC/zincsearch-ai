"""CISA BOD 26-04 Table 1: one assertion per row, copied from the published table."""
from datetime import date, datetime, timezone

import pytest

from kubesearch import repo as _repo, risk

ROWS = [  # (exposed, kev, automatable, impact, expected band)
    (True, True, True, "total", "3d_forensic"), (True, True, True, "partial", "3d"), (True, True, False, "total", "3d_forensic"),
    (True, True, False, "partial", "14d"), (True, False, True, "total", "3d"), (True, False, True, "partial", "14d"),
    (True, False, False, "total", "14d"), (True, False, False, "partial", "60d"), (False, True, True, "total", "3d_forensic"),
    (False, True, True, "partial", "14d"), (False, True, False, "total", "14d"), (False, True, False, "partial", "14d"),
    (False, False, True, "total", "60d"), (False, False, True, "partial", "60d"), (False, False, False, "total", "upgrade"),
    (False, False, False, "partial", "upgrade"),
]


@pytest.mark.parametrize("exposed,kev,auto,impact,expected", ROWS)
def test_every_row_of_table_1(exposed, kev, auto, impact, expected):
    enr = {"kev": kev, "automatable": "yes" if auto else "no", "technical_impact": impact, "kev_added": None}
    assert risk.classify(exposed, enr, "CVE-2026-0001", date(2026, 12, 1))["band"] == expected


def test_table_has_sixteen_rows():
    assert len(risk.TABLE_1) == 16


def test_a_cve_nobody_has_looked_up_is_unassessed_not_low_risk():
    assert risk.classify(False, None, "CVE-2026-0002", date(2026, 12, 1))["band"] == "unassessed"


def test_missing_vulnrichment_on_a_non_kev_cve_uses_the_cisa_fallback():
    r = risk.classify(False, {"kev": False, "automatable": None, "technical_impact": None}, "CVE-2026-0003", date(2026, 12, 1))
    assert (r["automatable"], r["technical_impact"], r["band"]) == ("no", "total", "upgrade")
    assert r["assumed"] == ["automatable", "technical_impact"]


def test_missing_vulnrichment_on_a_kev_cve_assumes_the_worst_case():
    r = risk.classify(False, {"kev": True, "automatable": None, "technical_impact": None}, "CVE-2026-0004", date(2026, 12, 1))
    assert r["band"] == "3d_forensic"


def test_a_non_cve_id_is_assessed_without_a_lookup():
    assert risk.classify(False, None, "GHSA-xxxx-yyyy-zzzz", date(2026, 12, 1))["band"] == "upgrade"


def test_clock_starts_at_the_earlier_of_kev_date_and_first_seen_and_flags_overdue():
    now = datetime(2027, 1, 10, tzinfo=timezone.utc)
    enr = {"kev": True, "automatable": "no", "technical_impact": "partial", "kev_added": date(2026, 12, 20)}
    r = risk.classify(False, enr, "CVE-2026-0005", datetime(2027, 1, 5, tzinfo=timezone.utc), now)
    assert (r["band"], r["due"], r["overdue"]) == ("14d", "2027-01-03", True)


# --- exposure, enrichment and their audit trail (database) ---
def _finding(db, target, cluster, vuln="CVE-2026-0001"):
    db.execute(
        "INSERT INTO findings (fingerprint, scanner, kind, target, component, version, vuln_id, severity, title, status, data, source, cluster) "
        "VALUES (%s,'trivy','vulnerability',%s,'c','1',%s,'high','t','open','{}'::jsonb,'test',%s)", (f"{target}{cluster}{vuln}", target, vuln, cluster))


def test_exposure_is_looked_up_per_cluster_with_any_cluster_as_fallback(db) -> None:
    _finding(db, "img:a", "prod"); _finding(db, "img:a", "lab")
    _repo.set_exposure(db, "img:a", "prod", "public", "behind the ingress", "alice")
    rows = db.execute("SELECT * FROM findings WHERE target='img:a'").fetchall()
    _repo.attach_risk(db, rows)
    by = {r["cluster"]: r["risk"]["exposed"] for r in rows}
    assert by == {"prod": True, "lab": False}
    _repo.set_exposure(db, "img:a", "", "public", "everywhere", "alice")
    rows = db.execute("SELECT * FROM findings WHERE target='img:a'").fetchall()
    _repo.attach_risk(db, rows)
    assert all(r["risk"]["exposed"] for r in rows)


def test_exposure_changes_are_audited_and_taking_a_target_off_public_needs_a_reason(db) -> None:
    _repo.set_exposure(db, "img:b", "prod", "public", "why", "alice")
    with pytest.raises(_repo.Conflict):
        _repo.set_exposure(db, "img:b", "prod", "internal", "", "alice")
    _repo.set_exposure(db, "img:b", "prod", "internal", "pulled from the ingress", "alice")
    rows = db.execute("SELECT actor, detail FROM audit_log WHERE action='security.exposure' ORDER BY id").fetchall()
    assert [r["detail"]["exposure"] for r in rows] == ["public", "internal"]
    assert rows[1]["detail"]["previous"] == "public" and rows[1]["actor"] == "alice"


def _item(vuln, kev):
    return {"vuln_id": vuln, "kev": kev, "kev_added": None, "automatable": "yes", "technical_impact": "total", "source": "t"}


def test_enrichment_cannot_drop_a_kev_cve_without_approve_rights_and_every_batch_is_audited(db) -> None:
    _repo.upsert_enrichment(db, [_item("CVE-2026-0002", True)], "feeder")
    out = _repo.upsert_enrichment(db, [_item("CVE-2026-0002", False), _item("CVE-2026-0003", False)], "feeder")
    assert out == {"stored": 1, "held": ["CVE-2026-0002"]}
    assert db.execute("SELECT kev, set_by FROM vuln_enrichment WHERE vuln_id='CVE-2026-0002'").fetchone() == {"kev": True, "set_by": "feeder"}
    out = _repo.upsert_enrichment(db, [_item("CVE-2026-0002", False)], "alice", may_downgrade=True)
    assert out["held"] == [] and db.execute("SELECT kev FROM vuln_enrichment WHERE vuln_id='CVE-2026-0002'").fetchone()["kev"] is False
    audits = db.execute("SELECT detail FROM audit_log WHERE action='security.enrichment' ORDER BY id").fetchall()
    assert [a["detail"]["held_kev_downgrades"] for a in audits] == [[], ["CVE-2026-0002"], []]


def test_security_overview_scopes_public_targets_to_the_cluster(db) -> None:
    from kubesearch.config import get_settings
    here = get_settings().cluster_name
    _repo.set_exposure(db, "img:here", here, "public", "r", "alice")
    _repo.set_exposure(db, "img:other", "some-other-cluster", "public", "r", "alice")
    _repo.set_exposure(db, "img:all", "", "public", "r", "alice")
    assert _repo.security_overview(db)["public_targets"] == ["img:all", "img:here"]


def test_enrichment_keeps_the_earlier_kev_date_and_records_lowered_values(db) -> None:
    first = {**_item("CVE-2026-0004", True), "kev_added": date(2026, 9, 2)}
    _repo.upsert_enrichment(db, [first], "feeder")
    later = {**first, "kev_added": date(2026, 10, 1), "source": "refetched"}
    assert _repo.upsert_enrichment(db, [later], "feeder")["held"] == []
    kept = db.execute("SELECT kev_added, source FROM vuln_enrichment WHERE vuln_id='CVE-2026-0004'").fetchone()
    assert kept == {"kev_added": date(2026, 9, 2), "source": "refetched"}  # earliest date kept, everything else refreshed
    lower = {**first, "automatable": "no", "technical_impact": "partial"}
    assert _repo.upsert_enrichment(db, [lower], "feeder")["held"] == []
    last = db.execute("SELECT detail FROM audit_log WHERE action='security.enrichment' ORDER BY id DESC LIMIT 1").fetchone()["detail"]
    assert last["lowered_count"] == 1 and last["held_count"] == 0 and last["lowered"] == [{"cve": "CVE-2026-0004", "automatable": ["yes", "no"], "technical_impact": ["total", "partial"]}]


def test_overview_lists_every_image_with_its_declared_exposure(db) -> None:
    from kubesearch.config import get_settings
    here = get_settings().cluster_name
    _finding(db, "img:web", here, "CVE-2026-0010"); _finding(db, "img:web", here, "CVE-2026-0011"); _finding(db, "img:db", here, "CVE-2026-0012")
    _repo.set_exposure(db, "img:web", here, "public", "behind the ingress", "alice")
    _repo.set_exposure(db, "img:gone", here, "public", "no open findings now", "alice")
    imgs = {i["target"]: i for i in _repo.security_overview(db)["images"]}
    assert imgs["img:web"]["findings"] == 2 and imgs["img:web"]["exposure"] == "public" and imgs["img:web"]["reason"] == "behind the ingress"
    assert imgs["img:web"]["set_by"] == "alice" and imgs["img:web"]["scope"] == "cluster"
    assert imgs["img:db"]["exposure"] == "internal" and imgs["img:db"]["scope"] is None
    assert imgs["img:gone"]["findings"] == 0 and imgs["img:gone"]["exposure"] == "public"
    assert [i["target"] for i in _repo.security_overview(db)["images"]][:2] == ["img:web", "img:gone"]  # public first, then most findings


def test_security_trend_counts_a_cve_as_kev_only_from_its_kev_date_and_tracks_past_due(db) -> None:
    from datetime import timedelta
    from kubesearch.config import get_settings
    here = get_settings().cluster_name
    _finding(db, "img:t", here, "CVE-2026-0020")
    db.execute("UPDATE findings SET first_seen = now() - interval '40 days' WHERE vuln_id = 'CVE-2026-0020'")
    kev_day = (date.today() - timedelta(days=10))
    _repo.upsert_enrichment(db, [{**_item("CVE-2026-0020", True), "kev_added": kev_day, "technical_impact": "partial"}], "feeder")
    pts = {p["date"]: p for p in _repo.security_trend(db, 30)["points"]}
    before = pts[(kev_day - timedelta(days=1)).isoformat()]
    after = pts[date.today().isoformat()]
    assert before["soon"] == 0 and before["d60"] == 1  # not in the KEV yet: 60-day band
    assert after["soon"] == 1 and after["overdue"] == 1  # in the KEV and automatable: the clock started at first sight 40 days ago, so it is past due


def test_security_trend_leaves_out_accepted_risks_and_treats_unlooked_up_past_cves_as_not_kev(db) -> None:
    from kubesearch.config import get_settings
    here = get_settings().cluster_name
    _finding(db, "img:acc", here, "CVE-2026-0030")
    db.execute("UPDATE findings SET status='accepted' WHERE vuln_id='CVE-2026-0030'")
    _finding(db, "img:old", here, "CVE-2026-0031")
    db.execute("UPDATE findings SET status='resolved', first_seen = now() - interval '20 days', resolved_at = now() - interval '5 days' WHERE vuln_id='CVE-2026-0031'")
    today = _repo.security_trend(db, 30)["points"]
    assert today[-1]["upgrade"] == 0 and today[-1]["d60"] == 0 and today[-1]["soon"] == 0  # the accepted one is left out, the resolved one is gone
    mid = [p for p in today if p["upgrade"] == 1]  # not in the KEV, not exposed, automatable no, total control: fix on system upgrade
    assert mid and all(p["unassessed"] == 0 for p in today)  # open in the past, counted by the fallback, not as unassessed
    assert "CVE-2026-0031" in _repo.history_cves(db) and "CVE-2026-0030" not in _repo.history_cves(db)
