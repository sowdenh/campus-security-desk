# Campus security desk

A small security operations desk for a made-up university, in Python. It:

- ranks weaknesses by real risk, not only by score
- tracks each one until a scan proves it is fixed
- searches web, login and network logs for signs of an attack
- keeps evidence with fingerprints, a custody log and legal holds
- writes one report for leaders, one for technicians and a worklist for each owner

The CVE details are real. The machines, logs and events are made up.

## See the results

- [Summary for leadership](reports/leadership.md)
- [Technical findings](reports/technical.md)
- [Investigation](reports/investigation.md)
- [Rules, sources and limits](docs/rules.md)

## Run it

Needs Python 3.11 or newer, and nothing else:

```
python run.py
```

To check later that the evidence was not changed:

```
python check_case.py
```

To run the tests:

```
python -m pip install -r requirements.txt
python -m pytest
```

## Where things are

| Path | Holds |
| --- | --- |
| `desk/priority.py` | How urgent a finding is, and why |
| `desk/tracker.py` | Following findings from scan to scan |
| `desk/detect.py` | Rules that search the logs |
| `desk/evidence.py` | Evidence copies, custody log, legal hold |
| `desk/report.py` | The reports |
| `case_notes/` | Conclusions written by a person, copied into the reports |
| `data/` | Inventory, scans, logs, exceptions, reported addresses |
| `make_data.py` | Writes the made-up scans and logs |
