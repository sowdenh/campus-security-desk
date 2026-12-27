from datetime import datetime, timedelta, timezone

from desk import detect

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def logins(accounts, gap=10, result="failure"):
    return [{"time": START + timedelta(seconds=gap * n), "user": f"user{n}", "source": "203.0.113.1",
             "result": result} for n in range(accounts)]


def flows(times, sent=300):
    return [{"time": START + timedelta(seconds=t), "source": "10.0.0.1", "destination": "198.51.100.1",
             "bytes_out": sent} for t in times]


def test_exploit_request_is_found_and_normal_request_is_not(tmp_path):
    log = tmp_path / "web.log"
    line = '203.0.113.1 - - [09/Dec/2026:14:00:00 +0000] "GET {} HTTP/1.1" {} 10\n'
    log.write_text(line.format("/index.php?id=12", 200) + line.format("/index.php?%ADd+x", 200)
                   + line.format("/index.php?%add+x", 403) + "broken line\n")
    events, unread = detect.read_web_log(log)
    alerts = list(detect.web_exploits(events, "web"))
    assert unread == 1
    assert ["accepted" in a["detail"] for a in alerts] == [True, False]


def test_many_accounts_is_spraying_but_one_forgotten_password_is_not():
    assert [a["rule"] for a in detect.password_spraying(logins(10), "sso")] == ["password-spray"]
    assert not list(detect.password_spraying(logins(9), "sso"))
    same_person = [{**event, "user": "user1"} for event in logins(30)]
    assert not list(detect.password_spraying(same_person, "sso"))


def test_slow_failures_are_missed():
    """A known gap: guesses spread over hours stay under the 30-minute rule."""
    assert not list(detect.password_spraying(logins(30, gap=600), "sso"))


def test_login_after_spraying_is_reported_but_an_earlier_one_is_not():
    late = {**logins(1, result="success")[0], "time": START + timedelta(minutes=5), "user": "guessed"}
    early = {**late, "time": START - timedelta(minutes=5), "user": "earlier"}
    found = [a["detail"] for a in detect.password_spraying([early, *logins(10), late], "sso")
             if a["rule"] == "login-after-spray"]
    assert len(found) == 1 and "guessed" in found[0]


def test_regular_contact_is_a_beacon_and_irregular_is_not():
    assert len(list(detect.beacons(flows(range(0, 6000, 300))))) == 1
    assert not list(detect.beacons(flows(range(0, 5700, 300))))  # one contact too few
    assert not list(detect.beacons(flows([n * n * 10 for n in range(30)])))


def test_large_upload_threshold():
    assert list(detect.large_uploads(flows([0], sent=1_000_000_000)))
    assert not list(detect.large_uploads(flows([0], sent=999_999_999)))


def test_known_good_needs_the_same_rule_source_and_destination():
    good = [{"rule": "beacon", "source": "a", "destination": "b", "reason": "updates"}]
    alerts = [{"rule": "beacon", "source": "a", "destination": "b"},
              {"rule": "beacon", "source": "a", "destination": "c"},
              {"rule": "large-upload", "source": "a", "destination": "b"}]
    kept, set_aside = detect.split_known_good(alerts, good)
    assert kept == alerts[1:]
    assert set_aside[0]["reason"] == "updates"
