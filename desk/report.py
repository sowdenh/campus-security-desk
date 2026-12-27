"""Write the reports: one page for leaders, details for technicians, a list per owner.

The code fills in facts and counts. Judgement (what probably happened, what to
do about it) is written by a person in case_notes/ and copied in unchanged.
"""

import csv
import re

from desk.tracker import STATES


def table(header, rows):
    clean = [[str(cell).replace("|", "\\|") for cell in row] for row in rows]
    lines = ["| " + " | ".join(header) + " |", "|" + " --- |" * len(header)]
    return "\n".join(lines + ["| " + " | ".join(row) + " |" for row in clean])


def save(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.strip() + "\n", encoding="utf-8", newline="\n")


def count(number, one, many=None):
    return f"{number} {one if number == 1 else many or one + 's'}"


def metrics(records):
    fixed = [r for r in records if r["state"] == "fixed"]
    return {
        **{state: sum(r["state"] == state for r in records) for state in STATES},
        "urgent_overdue": sum(r["state"] == "overdue" and r["priority"] == "P1" for r in records),
        "fixed_in_time": sum(r["fixed_in_time"] for r in fixed),
    }


def leadership(records, gaps, notes, today):
    numbers = metrics(records)
    urgent = [r for r in records if r["state"] == "overdue" and r["priority"] == "P1"]
    owners = sorted({r["owner"] for r in records if r["state"] != "fixed"})
    by_owner = [[owner, *(sum(r["owner"] == owner and r["state"] == s for r in records) for s in STATES[:4])]
                for owner in owners]
    by_owner.sort(key=lambda row: (-row[1], row[0]))
    return f"""
# Security summary for leadership

{today:%B %d, %Y} · Made-up university, made-up data

{notes}

## Where we stand

- **{count(numbers['overdue'], 'weakness is', 'weaknesses are')} past the deadline**, {numbers['urgent_overdue']} of them in the most urgent group.
- **{numbers['fixed']} fixed**, {numbers['fixed_in_time']} of them confirmed by a scan before the deadline. Monthly scans cannot show
  whether a 2-day or 7-day deadline was met, so urgent fixes need their own scan right after the work.
- **{numbers['unconfirmed']} may be fixed, but we could not check.**
- **{count(len(gaps), 'machine')} we cannot vouch for**: the last scan could not check them, or they are missing from our inventory.

{table(['Owner', 'Overdue', 'Open, in time', 'Could not check', 'Risk accepted'], by_owner)}

## Most urgent

{table(['Machine', 'Owner', 'Days late'], [[r['host'], r['owner'], r['days_late']] for r in urgent])}
"""


def technical(records, gaps, scans, today):
    active = [r for r in records if r["state"] != "fixed"]
    fixed = [r for r in records if r["state"] == "fixed"]
    return f"""
# Technical findings

As of {today}. Scans used: {', '.join(str(s['date']) for s in scans)}.

## Work to do, most urgent first

{table(['Priority', 'State', 'Machine', 'Weakness', 'Why this priority', 'Fix', 'Due', 'Days late', 'Notes'],
       [[r['priority'], r['state'], f"{r['host']}:{r['port']}", f"{r['cve']} {r['name']}", r['reason'], r['fix'],
         r['due'], r['days_late'], r['notes']] for r in active])}

## Fixed

{table(['Machine', 'Weakness', 'First seen', 'Confirmed fixed', 'Deadline', 'In time'],
       [[r['host'], r['cve'], r['opened'], r['fixed_on'], r['due'], 'yes' if r['fixed_in_time'] else 'no']
        for r in fixed])}

Scans are about a month apart, so a fix can be confirmed weeks after it was made. "No" can mean the fix was
late, or only that the check was.

## Machines the last scan could not vouch for

{table(['Machine', 'Problem'], gaps)}
"""


def investigation(case, notes, evidence_files):
    alerts = [[f"{a['time']:%Y-%m-%d %H:%M:%S}", a["source"], a["destination"], a["detail"], a["technique"],
               a["indicator"]] for a in case["alerts"]]
    weak = {(r["host"], r["cve"]): r for a in case["alerts"] for r in a["weaknesses"]}
    links = "\n".join(
        f"- {r['host']} had {r['cve']} {r['state']}: first seen {r['opened']}, due {r['due']}, "
        f"{r['days_late']} days late." for r in weak.values()) or "- None."
    return f"""
# Investigation: admissions-web and sso-gateway

All times are UTC. The logs and addresses are made up.

## Timeline

{table(['Time', 'From', 'To', 'What the log shows', 'ATT&CK technique', 'Reported address'], alerts)}

## Link to known weaknesses

{links}

{notes}

## Set aside as expected

{table(['Rule', 'From', 'To', 'Why'], [[a['rule'], a['source'], a['destination'], a['reason']]
                                       for a in case['set_aside']])}

Log lines that could not be read: {case['unread_lines']}.

## Evidence collected

{table(['File', 'SHA-256'], [[name, f'`{value}`'] for name, value in evidence_files])}
"""


def worklists(records, folder):
    """One CSV per owner. Old lists are removed so nobody works from a stale one."""
    folder.mkdir(parents=True, exist_ok=True)
    for old in folder.glob("*.csv"):
        old.unlink()
    columns = ["priority", "state", "host", "port", "cve", "name", "fix", "due", "days_late", "notes"]
    for owner in sorted({r["owner"] for r in records if r["state"] != "fixed"}):
        name = re.sub(r"[^a-z]+", "-", owner.lower()).strip("-")
        with (folder / f"{name}.csv").open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, columns, extrasaction="ignore", lineterminator="\n")
            writer.writeheader()
            writer.writerows(r for r in records if r["owner"] == owner and r["state"] != "fixed")


def write_all(folder, notes, records, gaps, scans, case, evidence_files, today):
    written = {name: (notes / f"{name}.md").read_text(encoding="utf-8").strip()
               for name in ("leadership", "investigation")}
    save(folder / "leadership.md", leadership(records, gaps, written["leadership"], today))
    save(folder / "technical.md", technical(records, gaps, scans, today))
    save(folder / "investigation.md", investigation(case, written["investigation"], evidence_files))
    worklists(records, folder / "worklists")
