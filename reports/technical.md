# Technical findings

As of 2026-12-14. Scans used: 2026-10-05, 2026-11-02, 2026-12-07.

## Work to do, most urgent first

| Priority | State | Machine | Weakness | Why this priority | Fix | Due | Days late | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P1 | overdue | admissions-web:443 | CVE-2024-4577 PHP on Windows argument injection | attackers use it; reachable from the internet and holds restricted data | Upgrade PHP to 8.1.29 / 8.2.20 / 8.3.8 or newer | 2026-10-07 | 68 |  |
| P1 | overdue | library-search:8443 | CVE-2021-44228 Log4Shell (Apache Log4j) | attackers use it; reachable from the internet | Upgrade Log4j to 2.17.1 or newer | 2026-12-09 | 5 | came back after being fixed |
| P1 | overdue | unlisted-10-20-3-99:8080 | CVE-2021-44228 Log4Shell (Apache Log4j) | attackers use it; machine is not in the inventory, so the worst is assumed | Upgrade Log4j to 2.17.1 or newer | 2026-12-09 | 5 | machine is not in the inventory |
| P2 | overdue | print-01:445 | CVE-2021-34527 PrintNightmare (Windows Print Spooler) | attackers use it; internal machine without restricted data | Install current Windows updates and let only administrators add printer drivers | 2026-10-12 | 63 | exception expired 2026-11-30 |
| P2 | overdue | alumni-web:443 | CVE-2023-44487 HTTP/2 Rapid Reset | attackers use it, but only to cause outages; reachable from the internet | Install the web server vendor's update | 2026-11-09 | 35 |  |
| P2 | overdue | genomics-hpc:22 | CVE-2023-38408 OpenSSH agent forwarding | score 9.8, not known to be used by attackers; reachable from the internet | Upgrade OpenSSH to 9.3p2 or newer (or the vendor's patched build) | 2026-11-09 | 35 |  |
| P3 | overdue | wiki-app:443 | CVE-2016-2183 SWEET32 (3DES ciphers) | score 7.5, not known to be used by attackers; reachable from the internet | Turn off 3DES cipher suites | 2026-11-04 | 40 |  |
| P4 | overdue | genomics-hpc:22 | CVE-2023-48795 Terrapin (SSH handshake) | score 5.9, not known to be used by attackers; reachable from the internet | Update SSH on both the server and its clients | 2026-12-04 | 10 |  |
| P3 | open | sso-gateway:22 | CVE-2024-6387 regreSSHion (OpenSSH server) | score 8.1, not known to be used by attackers; reachable from the internet and holds restricted data | Upgrade OpenSSH to 9.8p1 or newer (or the vendor's patched build) | 2027-01-06 | 0 |  |
| P1 | unconfirmed | hr-files:445 | CVE-2017-0144 EternalBlue (Windows SMBv1) | attackers use it; holds restricted data | Install the MS17-010 update and turn off SMBv1 | 2026-10-07 | 68 | last scan of this machine: login failed |
| P2 | accepted | lab-scope-pc:445 | CVE-2017-0144 EternalBlue (Windows SMBv1) | attackers use it; internal machine without restricted data | Install the MS17-010 update and turn off SMBv1 | 2026-10-12 | 0 | exception expires 2027-03-31 |

## Fixed

| Machine | Weakness | First seen | Confirmed fixed | Deadline | In time |
| --- | --- | --- | --- | --- | --- |
| dc-01 | CVE-2020-1472 | 2026-10-05 | 2026-11-02 | 2026-10-07 | no |
| wiki-app | CVE-2023-22515 | 2026-10-05 | 2026-11-02 | 2026-10-07 | no |
| alumni-web | CVE-2016-2183 | 2026-10-05 | 2026-12-07 | 2026-11-04 | no |
| genomics-hpc | CVE-2024-6387 | 2026-10-05 | 2026-12-07 | 2026-11-04 | no |

Scans are about a month apart, so a fix can be confirmed weeks after it was made. "No" can mean the fix was
late, or only that the check was.

## Machines the last scan could not vouch for

| Machine | Problem |
| --- | --- |
| hr-files | login failed |
| chem-store | unreachable |
| unlisted-10-20-3-99 | not in the inventory |
