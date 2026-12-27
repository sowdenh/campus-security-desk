"""Look for signs of an attack in the web, login and network logs.

Each rule names the MITRE ATT&CK technique it looks for. A rule finding
something is a lead to investigate, not proof.
"""

import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from statistics import mean, pstdev

SPRAY_ACCOUNTS = 10                      # failed logins to this many accounts...
SPRAY_WINDOW = timedelta(minutes=30)     # ...from one address within this time
BEACON_CONTACTS = 20                     # at least this many contacts...
BEACON_VARIATION = 0.1                   # ...at nearly equal gaps (spread / average)
LARGE_UPLOAD = 1_000_000_000             # bytes in one connection

WEB_LINE = re.compile(r'(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+)')
# CVE-2024-4577 sends a soft hyphen (%AD) that Windows turns into a normal one.
PHP_EXPLOIT = re.compile(r"\?.*%ad", re.IGNORECASE)


def alert(rule, technique, when, source, destination, detail):
    return {"rule": rule, "technique": technique, "time": when, "source": source,
            "destination": destination, "detail": detail}


def read_jsonl(path):
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        event["time"] = datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
        events.append(event)
    return events


def read_web_log(path):
    events, unread = [], 0
    for line in path.read_text(encoding="utf-8").splitlines():
        match = WEB_LINE.match(line)
        if not match:
            unread += 1
            continue
        source, stamp, method, target, status, _ = match.groups()
        events.append({"time": datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z"), "source": source,
                       "method": method, "target": target, "status": int(status)})
    return events, unread


def web_exploits(events, server):
    for event in events:
        if PHP_EXPLOIT.search(event["target"]):
            answer = "server blocked it" if event["status"] in (401, 403) else "server accepted the request"
            yield alert("web-exploit", "T1190 Exploit Public-Facing Application", event["time"],
                        event["source"], server,
                        f"Request matching CVE-2024-4577, answered {event['status']} ({answer})")


def password_spraying(events, server):
    by_source = defaultdict(list)
    for event in events:
        by_source[event["source"]].append(event)
    for source, attempts in by_source.items():
        attempts.sort(key=lambda e: e["time"])
        failures = [e for e in attempts if e["result"] == "failure"]
        for first in failures:
            window = [e for e in failures if first["time"] <= e["time"] <= first["time"] + SPRAY_WINDOW]
            accounts = {e["user"] for e in window}
            if len(accounts) >= SPRAY_ACCOUNTS:
                yield alert("password-spray", "T1110.003 Password Spraying", first["time"], source, server,
                            f"Failed logins to {len(accounts)} accounts within 30 minutes")
                for entry in attempts:
                    if entry["result"] == "success" and entry["time"] >= first["time"]:
                        yield alert("login-after-spray", "T1078 Valid Accounts", entry["time"], source, server,
                                    f"Successful login as {entry['user']} from the same address")
                break


def beacons(flows):
    pairs = defaultdict(list)
    for flow in flows:
        pairs[flow["source"], flow["destination"]].append(flow["time"])
    for (source, destination), times in pairs.items():
        if len(times) < BEACON_CONTACTS:
            continue
        times.sort()
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        if mean(gaps) > 0 and pstdev(gaps) / mean(gaps) <= BEACON_VARIATION:
            yield alert("beacon", "T1071.001 Web Protocols", times[0], source, destination,
                        f"{len(times)} contacts, one about every {round(mean(gaps))} seconds")


def large_uploads(flows):
    for flow in flows:
        if flow["bytes_out"] >= LARGE_UPLOAD:
            yield alert("large-upload", "T1041 Exfiltration Over C2 Channel", flow["time"], flow["source"],
                        flow["destination"], f"{flow['bytes_out'] / 1e9:.2f} GB sent in one connection")


def split_known_good(alerts, known_good):
    """Separate expected activity from the rest, keeping the reason it was set aside."""
    kept, set_aside = [], []
    for item in alerts:
        reason = next((k["reason"] for k in known_good
                       if k["rule"] == item["rule"] and k["source"] == item["source"]
                       and k["destination"] in ("*", item["destination"])), None)
        if reason:
            set_aside.append({**item, "reason": reason})
        else:
            kept.append(item)
    return kept, set_aside


def investigate(logs, assets, indicators, known_good, records):
    """Run every rule, then add what is known about each address and machine."""
    names = {asset["address"]: host for host, asset in assets.items()}
    reported = {row["address"]: row["source"] for row in indicators}
    web, unread = read_web_log(logs / "admissions-web_access.log")
    logins = read_jsonl(logs / "sso-gateway_logins.jsonl")
    flows = read_jsonl(logs / "network_flows.jsonl")

    alerts = [*web_exploits(web, "admissions-web"), *password_spraying(logins, "sso-gateway"),
              *beacons(flows), *large_uploads(flows)]
    kept, set_aside = split_known_good(alerts, known_good)

    for item in kept:
        ends = [item["source"], item["destination"]]
        item["host"] = next((names.get(end, end) for end in ends if end in names or end in assets), "")
        item["indicator"] = next((f"{end}: {reported[end]}" for end in ends if end in reported), "")
        item["weaknesses"] = [r for r in records if r["host"] == item["host"]
                              and r["state"] != "fixed" and r["cve"] in item["detail"]]
    kept.sort(key=lambda a: a["time"])
    set_aside.sort(key=lambda a: a["time"])
    return {"alerts": kept, "set_aside": set_aside, "unread_lines": unread}
