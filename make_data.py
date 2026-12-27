"""Write the made-up scans and logs in data/. The same run always gives the same files.

Addresses come from ranges reserved for private use or documentation, so none
of them belongs to a real organisation.
"""

import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

DATA = Path(__file__).parent / "data"

SCAN_DATES = ["2026-10-05", "2026-11-02", "2026-12-07"]

# host, CVE, port, and which of the three scans saw it
FINDINGS = [
    ("admissions-web", "CVE-2024-4577", 443, "xxx"),
    ("wiki-app", "CVE-2023-22515", 443, "x--"),
    ("wiki-app", "CVE-2016-2183", 443, "xxx"),
    ("alumni-web", "CVE-2023-44487", 443, "-xx"),
    ("alumni-web", "CVE-2016-2183", 443, "xx-"),
    ("library-search", "CVE-2021-44228", 8443, "x-x"),
    ("sso-gateway", "CVE-2024-6387", 22, "--x"),
    ("dc-01", "CVE-2020-1472", 445, "x--"),
    ("hr-files", "CVE-2017-0144", 445, "xx-"),
    ("print-01", "CVE-2021-34527", 445, "xxx"),
    ("genomics-hpc", "CVE-2023-38408", 22, "-xx"),
    ("genomics-hpc", "CVE-2024-6387", 22, "xx-"),
    ("genomics-hpc", "CVE-2023-48795", 22, "xxx"),
    ("lab-scope-pc", "CVE-2017-0144", 445, "xxx"),
    ("unlisted-10-20-3-99", "CVE-2021-44228", 8080, "--x"),
]

# Anything not listed here was scanned properly.
SCAN_PROBLEMS = {
    ("2026-12-07", "hr-files"): "login failed",
    ("2026-11-02", "chem-store"): "unreachable",
    ("2026-12-07", "chem-store"): "unreachable",
}


def write_csv(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def write_lines(path, lines):
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def make_scans():
    with (DATA / "assets.csv").open(encoding="utf-8") as file:
        known = [row["host"] for row in csv.DictReader(file)]
    for number, date in enumerate(SCAN_DATES):
        seen = [f for f in FINDINGS if f[3][number] == "x"]
        hosts = known + sorted({f[0] for f in seen} - set(known))
        write_csv(DATA / "scans" / f"{date}_findings.csv", ["host", "cve", "port"],
                  [f[:3] for f in seen])
        write_csv(DATA / "scans" / f"{date}_hosts.csv", ["host", "result"],
                  [(h, SCAN_PROBLEMS.get((date, h), "ok")) for h in hosts])


def make_web_log(rng):
    start = datetime(2026, 12, 9, 0, 0)
    pages = ["/", "/apply", "/apply/status", "/deadlines", "/forms/index.php?id=12"]
    lines = []

    def add(when, source, method, target, status, size):
        stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
        lines.append((when, f'{source} - - [{stamp}] "{method} {target} HTTP/1.1" {status} {size}'))

    for _ in range(400):
        add(start + timedelta(seconds=rng.randrange(86400)), f"192.0.2.{rng.randrange(100, 200)}",
            "GET", rng.choice(pages), 200, rng.randrange(900, 9000))
    exploit = "/forms/index.php?%ADd+allow_url_include%3D1"
    add(start.replace(hour=3), "10.20.9.5", "POST", exploit, 403, 199)
    add(start.replace(hour=13, minute=58, second=11), "203.0.113.66", "POST", exploit, 403, 199)
    add(start.replace(hour=14, minute=2, second=37), "203.0.113.66", "POST", exploit, 200, 4312)
    write_lines(DATA / "logs" / "admissions-web_access.log", [line for _, line in sorted(lines)])


def make_login_log(rng):
    start = datetime(2026, 12, 9, 0, 0)
    events = []

    def add(when, user, source, result):
        events.append({"time": when.isoformat() + "Z", "user": user, "source": source, "result": result})

    for _ in range(250):
        add(start + timedelta(seconds=rng.randrange(86400)), f"user{rng.randrange(1, 90):03}",
            f"192.0.2.{rng.randrange(100, 200)}", "success")
    for minute in range(7):  # one person who forgot a password
        add(start.replace(hour=9, minute=minute), "user014", "192.0.2.114",
            "success" if minute == 6 else "failure")
    for number in range(30):  # one guess each against many accounts
        add(start.replace(hour=11) + timedelta(seconds=40 * number), f"user{number + 20:03}",
            "203.0.113.40", "success" if number == 23 else "failure")
    events.sort(key=lambda e: e["time"])
    write_lines(DATA / "logs" / "sso-gateway_logins.jsonl", [json.dumps(e) for e in events])


def make_flow_log(rng):
    start = datetime(2026, 12, 9, 0, 0)
    flows = []

    def add(when, source, destination, sent):
        flows.append({"time": when.isoformat() + "Z", "source": source, "destination": destination,
                      "port": 443, "bytes_out": sent})

    for _ in range(500):
        add(start + timedelta(seconds=rng.randrange(86400)), f"10.20.{rng.choice([1, 2, 3])}.{rng.randrange(10, 14)}",
            f"192.0.2.{rng.randrange(100, 200)}", rng.randrange(500, 90000))
    for number in range(288):
        add(start + timedelta(minutes=5 * number), "10.20.1.13", "192.0.2.20", 640)
    for number in range(110):
        add(start.replace(hour=14, minute=6) + timedelta(seconds=300 * number + rng.randrange(-6, 7)),
            "10.20.1.10", "198.51.100.77", rng.randrange(300, 420))
    add(start.replace(hour=1), "10.20.2.13", "192.0.2.50", 48_000_000_000)
    add(start.replace(hour=19, minute=41, second=5), "10.20.1.10", "198.51.100.77", 1_850_000_000)
    flows.sort(key=lambda f: f["time"])
    write_lines(DATA / "logs" / "network_flows.jsonl", [json.dumps(f) for f in flows])


if __name__ == "__main__":
    rng = random.Random(26)
    make_scans()
    make_web_log(rng)
    make_login_log(rng)
    make_flow_log(rng)
    print("Wrote data/scans and data/logs")
