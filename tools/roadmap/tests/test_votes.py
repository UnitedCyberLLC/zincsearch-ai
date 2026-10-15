from __future__ import annotations

import json
import sys
import xml.dom.minidom
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import votes  # noqa: E402

NOW = datetime(2026, 10, 14, tzinfo=timezone.utc)


def issue(n, title, up=0, comments=0, **kw):
    return {"number": n, "title": title, "state": "open", "comments": comments, "reactions": {"+1": up, "-1": 99, "heart": 5}, **kw}


def test_ranking_uses_thumbs_up_only_and_breaks_ties_by_comments():
    reqs = votes.parse_issues([issue(1, "a", 3), issue(2, "b", 9), issue(3, "c", 3, comments=4), issue(4, "d", 0)])
    assert [r.number for r in reqs] == [2, 3, 1, 4]
    assert reqs[0].votes == 9, "-1 and other reactions are not votes"


def test_pull_requests_and_closed_issues_are_skipped():
    reqs = votes.parse_issues([issue(1, "real", 2), issue(2, "pr", 50, pull_request={"url": "x"}), issue(3, "closed", 40, state="closed")])
    assert [r.number for r in reqs] == [1]


def test_hostile_titles_cannot_break_out_of_the_svg():
    evil = '</text><script>alert(1)</script><a href="x">"&\x1b[31m‮'
    svg = votes.render(votes.parse_issues([issue(1, evil, 5), issue(2, "x" * 500, 1)]), "o/r", NOW)
    xml.dom.minidom.parseString(svg)  # well-formed
    assert "<script" not in svg and "\x1b" not in svg and "‮" not in svg
    assert "&lt;script&gt;" in svg
    assert "x" * 100 not in svg, "long titles are cut"


def test_hostile_repo_name_is_escaped():
    svg = votes.render([], 'o/r"><script>', NOW)
    xml.dom.minidom.parseString(svg)
    assert "<script>" not in svg


def test_empty_state_is_honest():
    svg = votes.render([], "o/r", NOW)
    assert "No requests yet" in svg and "2026-10-14" in svg
    xml.dom.minidom.parseString(svg)


def test_only_the_top_ten_are_drawn_and_bars_scale():
    svg = votes.render(votes.parse_issues([issue(i, f"req {i}", i) for i in range(1, 16)]), "o/r", NOW)
    assert svg.count("<rect ") == 1 + votes.TOP  # background + one bar each
    assert "#15" in svg and "#6 " in svg and "#5 " not in svg
    xml.dom.minidom.parseString(svg)


def test_bad_vote_counts_are_treated_as_zero():
    reqs = votes.parse_issues([{"number": 1, "title": "t", "reactions": {"+1": "lots"}}, {"number": 2, "title": "u", "reactions": {"+1": True}}, {"number": 3, "title": "v"}])
    assert [r.votes for r in reqs] == [0, 0, 0]


def test_offline_cli(tmp_path):
    src, out = tmp_path / "i.json", tmp_path / "out" / "v.svg"
    src.write_text(json.dumps([issue(7, "Add a kubectl plugin", 12)]))
    assert votes.main(["--input", str(src), "--out", str(out)]) == 0
    assert "Add a kubectl plugin" in out.read_text()


def test_repo_names_are_validated():
    import pytest

    with pytest.raises(SystemExit):
        votes.fetch("not a repo; rm -rf /", None)
