"""CISA BOD 26-04 Table 1: one assertion per row, copied from the published table."""
from datetime import date, datetime, timezone

import pytest

from kubesearch import risk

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
