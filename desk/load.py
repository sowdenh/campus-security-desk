"""Read the CSV files in data/."""

import csv
from datetime import date
from pathlib import Path


def rows(path):
    with Path(path).open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def assets(data):
    return {row["host"]: row for row in rows(data / "assets.csv")}


def cve_facts(data):
    facts = {row["cve"]: row for row in rows(data / "cve_facts.csv")}
    for fact in facts.values():
        fact["cvss"] = float(fact["cvss"])
    return facts


def exceptions(data):
    found = {}
    for row in rows(data / "exceptions.csv"):
        row["expires"] = date.fromisoformat(row["expires"])
        found[row["host"], row["cve"]] = row
    return found


def scans(data):
    """Every scan, oldest first: its date, how each host went, and what it found."""
    result = []
    for path in sorted((data / "scans").glob("*_findings.csv")):
        day = path.name.split("_")[0]
        result.append({
            "date": date.fromisoformat(day),
            "hosts": {r["host"]: r["result"] for r in rows(data / "scans" / f"{day}_hosts.csv")},
            "findings": {(r["host"], r["cve"], int(r["port"])) for r in rows(path)},
        })
    return result
