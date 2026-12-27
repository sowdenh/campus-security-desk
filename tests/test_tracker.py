from datetime import date

import pytest

from desk.tracker import coverage_gaps, track

FACTS = {"CVE-1": {"cvss": 7.5, "vector": "/C:H/I:H", "exploited_since": "", "name": "Test", "fix": "Update"}}
ASSETS = {"web": {"owner": "IT", "internet_facing": "no", "data_class": "internal"}}
KEY = ("web", "CVE-1", 443)
DAYS = [date(2026, 1, 1), date(2026, 2, 1), date(2026, 3, 1)]


def run(pattern, results=("ok", "ok", "ok"), exceptions=None, today=date(2026, 3, 2)):
    """pattern: one letter per scan, x where the finding was seen."""
    scans = [{"date": day, "hosts": {"web": result}, "findings": {KEY} if seen == "x" else set()}
             for day, seen, result in zip(DAYS, pattern, results)]
    return track(ASSETS, FACTS, exceptions or {}, scans, today)[0]


def test_seen_past_its_deadline_is_overdue():
    record = run("xxx")
    assert (record["state"], record["due"], record["days_late"]) == ("overdue", date(2026, 1, 31), 30)


def test_deadline_day_itself_is_not_late():
    assert run("x", today=date(2026, 1, 31))["state"] == "open"
    assert run("x", today=date(2026, 2, 1))["state"] == "overdue"


def test_missing_from_a_good_scan_is_fixed():
    record = run("x--")
    assert (record["state"], record["fixed_on"], record["fixed_in_time"]) == ("fixed", DAYS[1], False)


@pytest.mark.parametrize("problem", ["login failed", "unreachable"])
def test_missing_from_a_failed_scan_is_not_fixed(problem):
    record = run("xx-", ("ok", "ok", problem))
    assert record["state"] == "unconfirmed"
    assert record["fixed_on"] is None
    assert problem in record["notes"]


def test_failed_scan_followed_by_a_good_one_is_fixed_then():
    assert run("x--", ("ok", "login failed", "ok"))["fixed_on"] == DAYS[2]


def test_returning_weakness_gets_a_new_deadline_and_a_note():
    record = run("x-x")
    assert (record["state"], record["opened"], record["reopened"]) == ("open", DAYS[2], 1)
    assert "came back" in record["notes"]


def test_exception_counts_only_until_it_expires():
    def with_expiry(day):
        return run("xxx", exceptions={("web", "CVE-1"): {"expires": day}})["state"]
    assert with_expiry(date(2026, 3, 2)) == "accepted"
    assert with_expiry(date(2026, 3, 1)) == "overdue"


def test_gaps_list_unchecked_unlisted_and_forgotten_machines():
    assets = {"web": {}, "files": {}, "forgotten": {}}
    scans = [{"hosts": {"web": "ok", "files": "login failed", "stranger": "ok"}}]
    assert coverage_gaps(assets, scans) == [
        ("files", "login failed"), ("forgotten", "not scanned"), ("stranger", "not in the inventory")]
