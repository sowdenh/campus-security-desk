# Rules and where they come from

## Deadlines

| Priority | When | Days to fix |
| --- | --- | --- |
| P1 | Attackers are known to use it to take over systems or data, and the machine is reachable from the internet or holds restricted data | 2 |
| P2 | Attackers use it but the machine is less exposed, or it only causes outages; or score 9+ on an exposed machine | 7 |
| P3 | Score 7 or more | 30 |
| P4 | Everything else | 60 |

These are my own rules for a made-up university, not Rutgers policy. The deadlines are in the range that real
universities publish: [Boston University](https://www.bu.edu/tech/?p=162714) and
[University of Colorado Boulder](https://www.colorado.edu/information-technology/policy/vulnerability-management-standard).

## When is something fixed?

Only when a later scan checked the machine properly and the weakness was gone. If the scanner could not log in
or reach the machine, the finding is marked `unconfirmed`. If a weakness returns, it gets a new deadline.

## Real and made-up data

- **Real:** the CVE numbers, scores and vectors, from the [National Vulnerability Database](https://nvd.nist.gov/),
  and the dates in `exploited_since`, when CISA listed each one as exploited. Checked December 2026.
- **Made up:** every machine, owner, scan, log, address, alert and event. `make_data.py` writes the scans and logs.

## Framework map

| Part of the project | NIST Cybersecurity Framework 2.0 | CIS Controls v8 |
| --- | --- | --- |
| Inventory and coverage gaps | ID.AM-01 inventories of hardware | 1 Inventory of enterprise assets |
| Scans and priorities | ID.RA-01 vulnerabilities identified and recorded | 7 Continuous vulnerability management |
| Deadlines, exceptions and worklists | ID.RA-06 risk responses chosen, tracked and communicated | 7 Continuous vulnerability management |
| Log rules | DE.CM-01 networks monitored, DE.AE-03 information correlated from multiple sources | 8 Audit log management, 13 Network monitoring and defense |
| Investigation notes | RS.AN-03 analysis establishes what took place | 17 Incident response management |
| Evidence and custody log | RS.AN-06 and RS.AN-07 records and data keep their integrity | 17 Incident response management |

The log rules also name the MITRE ATT&CK technique each one looks for.

## Known limits

- The password rule misses guesses spread over hours. `test_slow_failures_are_missed` shows this.
- The web rule knows one weakness, CVE-2024-4577.
- The custody log cannot stop someone who can rewrite the whole folder. Keep the last fingerprint elsewhere.
- The evidence practice copies log files. It is not disk or memory forensics.
- Input files are trusted to be well formed. A CVE missing from `cve_facts.csv` stops the run with an error.
