"""Keep copies of evidence so that later changes to them show up.

Every file gets a SHA-256 fingerprint. Every action on the case goes in a
custody log, where each entry includes the fingerprint of the one before it.
Changing or removing an earlier entry breaks the chain.

Limit: someone able to rewrite the whole folder could rebuild the whole chain.
So write the latest entry's fingerprint somewhere else, such as the case ticket.
"""

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path


class EvidenceError(Exception):
    pass


def fingerprint(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as file:
        while block := file.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def entry_fingerprint(entry):
    content = {key: value for key, value in entry.items() if key != "fingerprint"}
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()


class Case:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.files = self.folder / "files"
        self.log = self.folder / "custody.jsonl"

    @classmethod
    def open_new(cls, folder, person, reason):
        case = cls(folder)
        if case.log.exists():
            raise EvidenceError(f"{folder} already holds a case")
        case.files.mkdir(parents=True)
        case.record(person, "opened", reason)
        return case

    def entries(self):
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def record(self, person, action, detail, **extra):
        previous = self.entries()[-1]["fingerprint"] if self.log.exists() else ""
        entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "person": person,
                 "action": action, "detail": detail, **extra, "previous": previous}
        entry["fingerprint"] = entry_fingerprint(entry)
        with self.log.open("a", encoding="utf-8", newline="\n") as file:
            file.write(json.dumps(entry) + "\n")
        return entry

    def collect(self, source, person):
        """Copy a file in, and check that the copy matches the original."""
        source = Path(source)
        copy = self.files / source.name
        if copy.exists():
            raise EvidenceError(f"{source.name} was already collected; evidence is never overwritten")
        before = fingerprint(source)
        shutil.copy2(source, copy)
        if fingerprint(copy) != before:
            copy.unlink()
            raise EvidenceError(f"The copy of {source.name} does not match the original")
        self.record(person, "collected", f"Copied from {source.name}", file=source.name, sha256=before)

    def transfer(self, giver, receiver, reason):
        self.record(giver, "transferred", f"To {receiver}: {reason}")

    def on_hold(self):
        changes = [e["action"] for e in self.entries() if e["action"] in ("hold placed", "hold lifted")]
        return bool(changes) and changes[-1] == "hold placed"

    def place_hold(self, person, reason):
        self.record(person, "hold placed", reason)

    def lift_hold(self, person, reason):
        self.record(person, "hold lifted", reason)

    def dispose(self, person, reason):
        """Delete the evidence files but keep the custody log. Refused during a legal hold."""
        if self.on_hold():
            raise EvidenceError("This case is under legal hold; nothing may be deleted")
        self.record(person, "disposed", reason)
        shutil.rmtree(self.files)

    def problems(self, expected_last=None):
        """Return everything wrong with the case; an empty list means it checks out."""
        found, previous, entries = [], "", self.entries()
        for number, entry in enumerate(entries, 1):
            if entry["previous"] != previous or entry_fingerprint(entry) != entry["fingerprint"]:
                found.append(f"custody entry {number} was changed, or one before it was removed")
            previous = entry["fingerprint"]
        if expected_last and previous != expected_last:
            found.append("the last custody entry is not the one noted elsewhere")
        if entries and entries[-1]["action"] == "disposed":
            return found

        collected = {e["file"]: e["sha256"] for e in entries if e["action"] == "collected"}
        present = {path.name for path in self.files.iterdir()} if self.files.exists() else set()
        for name, expected in collected.items():
            if name not in present:
                found.append(f"{name} is missing")
            elif fingerprint(self.files / name) != expected:
                found.append(f"{name} was changed after it was collected")
        found += [f"{name} is not in the custody log" for name in sorted(present - set(collected))]
        return found
