"""Follow each finding from scan to scan until it is fixed.

The rule that matters most: a finding missing from a scan counts as fixed only
if that scan checked the machine properly. Otherwise nobody knows.
"""

from datetime import timedelta

from desk.priority import DAYS_TO_FIX, UNKNOWN_ASSET, prioritise

# Order used when sorting work
STATES = ["overdue", "open", "unconfirmed", "accepted", "fixed"]


def history(key, scans):
    """Return (still present?, opened, fixed on, times reopened, last check was conclusive?)."""
    opened = fixed_on = None
    reopened = 0
    present = False
    conclusive = True
    for scan in scans:
        if key in scan["findings"]:
            if not present:
                reopened += opened is not None
                opened = scan["date"]  # a returning weakness starts a new deadline
            present, fixed_on, conclusive = True, None, True
        elif present:
            conclusive = scan["hosts"].get(key[0]) == "ok"
            if conclusive:
                present, fixed_on = False, scan["date"]
    return present, opened, fixed_on, reopened, conclusive


def track(assets, facts, exceptions, scans, today):
    """Return one record per finding, most urgent first."""
    records = []
    for key in sorted(set().union(*(scan["findings"] for scan in scans))):
        host, cve, port = key
        asset = assets.get(host, UNKNOWN_ASSET)
        fact = facts[cve]
        priority, reason = prioritise(fact, asset)
        present, opened, fixed_on, reopened, conclusive = history(key, scans)
        due = opened + timedelta(days=DAYS_TO_FIX[priority])
        exception = exceptions.get((host, cve))

        if not present:
            state = "fixed"
        elif exception and exception["expires"] >= today:
            state = "accepted"
        elif not conclusive:
            state = "unconfirmed"
        elif due < today:
            state = "overdue"
        else:
            state = "open"

        notes = []
        if reopened:
            notes.append("came back after being fixed")
        if exception and present:
            word = "expires" if exception["expires"] >= today else "expired"
            notes.append(f"exception {word} {exception['expires']}")
        if state == "unconfirmed":
            notes.append(f"last scan of this machine: {scans[-1]['hosts'].get(host, 'not scanned')}")
        if host not in assets:
            notes.append("machine is not in the inventory")

        records.append({
            "host": host, "cve": cve, "port": port, "name": fact["name"], "fix": fact["fix"],
            "owner": asset["owner"], "priority": priority, "reason": reason, "state": state,
            "opened": opened, "due": due, "fixed_on": fixed_on, "reopened": reopened,
            "days_late": max((today - due).days, 0) if state in ("overdue", "unconfirmed") else 0,
            "fixed_in_time": fixed_on <= due if fixed_on else None,
            "notes": "; ".join(notes),
        })
    records.sort(key=lambda r: (STATES.index(r["state"]), r["priority"], -r["days_late"], r["host"], r["cve"]))
    return records


def coverage_gaps(assets, scans):
    """Machines the latest scan could not check, plus machines nobody listed."""
    latest = scans[-1]["hosts"]
    gaps = [(host, latest.get(host, "not scanned")) for host in assets if latest.get(host) != "ok"]
    return gaps + [(host, "not in the inventory") for host in latest if host not in assets]
