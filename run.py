"""Run the whole job: rank findings, search the logs, keep evidence, write reports."""

import argparse
from datetime import date, datetime
from pathlib import Path

from desk import detect, load, report, tracker
from desk.evidence import Case

ROOT = Path(__file__).parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--today", type=date.fromisoformat, default=date(2026, 12, 14),
                        help="the day to report for (default: 2026-12-14, to match the sample data)")
    today = parser.parse_args().today
    data = ROOT / "data"

    assets, scans = load.assets(data), load.scans(data)
    records = tracker.track(assets, load.cve_facts(data), load.exceptions(data), scans, today)
    gaps = tracker.coverage_gaps(assets, scans)

    # Preserve the logs first, then work on the copies.
    case = Case.open_new(ROOT / "cases" / f"{datetime.now():%Y%m%d-%H%M%S-%f}", "Analyst",
                         "Suspected break-in on admissions-web")
    case.place_hold("Analyst", "Practice legal hold")
    for log in sorted((data / "logs").iterdir()):
        case.collect(log, "Analyst")
    found = detect.investigate(case.files, assets, load.rows(data / "indicators.csv"),
                               load.rows(data / "known_good.csv"), records)
    case.record("Analyst", "examined", "Ran the detection rules on the copies")

    evidence_files = [(e["file"], e["sha256"]) for e in case.entries() if e["action"] == "collected"]
    report.write_all(ROOT / "reports", ROOT / "case_notes", records, gaps, scans, found,
                     evidence_files, today)

    numbers = report.metrics(records)
    print(f"Findings on {today}: " + ", ".join(f"{numbers[s]} {s}" for s in tracker.STATES))
    print("\nFix first:")
    for r in [r for r in records if r["state"] == "overdue"][:5]:
        print(f"  {r['priority']}  {r['host']:<20} {r['cve']:<15} {r['days_late']:>3} days late  ({r['reason']})")
    print("\nIn the logs:")
    for a in found["alerts"]:
        print(f"  {a['time']:%H:%M:%S}  {a['source']} to {a['destination']}: {a['detail']}")
    print(f"  ({len(found['set_aside'])} more set aside as expected activity)")
    print(f"\nEvidence: {case.folder.relative_to(ROOT)}, problems: {case.problems() or 'none'}")
    print(f"Note this fingerprint outside the case folder: {case.entries()[-1]['fingerprint']}")
    print("Reports: reports/leadership.md, technical.md, investigation.md and worklists/")


if __name__ == "__main__":
    main()
