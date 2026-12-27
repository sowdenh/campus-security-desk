"""Check the whole job against the story planted in the sample data."""

from datetime import date
from pathlib import Path

import pytest

from desk import detect, load, report, tracker
from desk.evidence import fingerprint

ROOT = Path(__file__).parent.parent
DATA = ROOT / "data"
TODAY = date(2026, 12, 14)


@pytest.fixture(scope="module")
def results():
    assets, scans = load.assets(DATA), load.scans(DATA)
    records = tracker.track(assets, load.cve_facts(DATA), load.exceptions(DATA), scans, TODAY)
    case = detect.investigate(DATA / "logs", assets, load.rows(DATA / "indicators.csv"),
                              load.rows(DATA / "known_good.csv"), records)
    return records, tracker.coverage_gaps(assets, scans), scans, case


def test_every_planted_step_is_found_in_order_and_nothing_else(results):
    assert [a["rule"] for a in results[3]["alerts"]] == [
        "password-spray", "login-after-spray", "web-exploit", "web-exploit", "beacon", "large-upload"]


def test_expected_activity_is_set_aside_with_a_reason(results):
    assert sorted(a["rule"] for a in results[3]["set_aside"]) == ["beacon", "large-upload", "web-exploit"]
    assert all(a["reason"] for a in results[3]["set_aside"])


def test_exploit_is_linked_to_the_overdue_finding(results):
    exploit = next(a for a in results[3]["alerts"] if a["rule"] == "web-exploit")
    assert [(r["cve"], r["state"]) for r in exploit["weaknesses"]] == [("CVE-2024-4577", "overdue")]


def test_break_in_server_is_first_in_the_queue(results):
    assert results[0][0]["host"] == "admissions-web"


def test_saved_reports_match_the_data(results, tmp_path):
    """Fails if someone changes the data or rules without running run.py again."""
    records, gaps, scans, case = results
    files = [(p.name, fingerprint(p)) for p in sorted((DATA / "logs").iterdir())]
    report.write_all(tmp_path, ROOT / "case_notes", records, gaps, scans, case, files, TODAY)
    made = {p.relative_to(tmp_path): p.read_text(encoding="utf-8") for p in tmp_path.rglob("*.*")}
    saved = {p.relative_to(ROOT / "reports"): p.read_text(encoding="utf-8")
             for p in (ROOT / "reports").rglob("*.*")}
    assert made == saved
