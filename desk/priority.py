"""Decide how urgent a finding is, and say why.

A severity score alone treats a lab PC and a public website the same. These
rules also ask whether attackers already use the weakness, whether they can
reach the machine, and what data it holds.
"""

DAYS_TO_FIX = {"P1": 2, "P2": 7, "P3": 30, "P4": 60}

# A machine missing from the inventory gets the cautious answer to every question.
UNKNOWN_ASSET = {"address": "", "owner": "Nobody (not in inventory)", "purpose": "Unknown",
                 "internet_facing": "yes", "data_class": "restricted"}


def allows_takeover(vector):
    """True if the weakness exposes or changes data, rather than only causing an outage."""
    return "/C:H" in vector or "/I:H" in vector


def prioritise(fact, asset):
    """Return (priority, reason)."""
    exposed = []
    if asset["internet_facing"] == "yes":
        exposed.append("reachable from the internet")
    if asset["data_class"] == "restricted":
        exposed.append("holds restricted data")
    where = " and ".join(exposed) or "internal machine without restricted data"
    if asset is UNKNOWN_ASSET:
        where = "machine is not in the inventory, so the worst is assumed"

    if fact["exploited_since"]:
        if not allows_takeover(fact["vector"]):
            return "P2", f"attackers use it, but only to cause outages; {where}"
        return ("P1" if exposed else "P2"), f"attackers use it; {where}"
    if fact["cvss"] >= 9 and exposed:
        return "P2", f"score {fact['cvss']}, not known to be used by attackers; {where}"
    if fact["cvss"] >= 7:
        return "P3", f"score {fact['cvss']}, not known to be used by attackers; {where}"
    return "P4", f"score {fact['cvss']}, not known to be used by attackers; {where}"
