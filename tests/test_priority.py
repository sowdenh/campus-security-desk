from desk.priority import UNKNOWN_ASSET, prioritise

TAKEOVER = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
OUTAGE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"


def fact(cvss, exploited="", vector=TAKEOVER):
    return {"cvss": cvss, "exploited_since": exploited, "vector": vector}


def asset(internet="no", data="internal"):
    return {"internet_facing": internet, "data_class": data}


def level(*args):
    return prioritise(*args)[0]


def test_exploited_and_reachable_is_most_urgent():
    assert level(fact(8.8, "2022-01-01"), asset(internet="yes")) == "P1"
    assert level(fact(8.8, "2022-01-01"), asset(data="restricted")) == "P1"
    assert level(fact(8.8, "2022-01-01"), asset()) == "P2"


def test_exploited_weakness_outranks_a_higher_score():
    assert level(fact(8.8, "2022-01-01"), asset("yes")) < level(fact(9.8), asset("yes"))


def test_outage_only_weakness_is_not_top_priority():
    assert level(fact(7.5, "2023-10-10", OUTAGE), asset("yes", "restricted")) == "P2"


def test_unexploited_weaknesses_follow_score_and_exposure():
    assert level(fact(9.0), asset("yes")) == "P2"
    assert level(fact(9.0), asset()) == "P3"
    assert level(fact(7.0), asset()) == "P3"
    assert level(fact(6.9), asset("yes", "restricted")) == "P4"


def test_unknown_machine_is_assumed_exposed_and_says_so():
    priority, reason = prioritise(fact(8.8, "2022-01-01"), UNKNOWN_ASSET)
    assert priority == "P1"
    assert "assumed" in reason
