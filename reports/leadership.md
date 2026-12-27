# Security summary for leadership

December 14, 2026 · Made-up university, made-up data

**The Admissions website was probably broken into on December 9.** The server had a weakness that attackers are
known to use. It was found on October 5, was due to be fixed by October 7, and was still there on December 7.
That evening 1.85 GB of data left the server. We do not yet know what the data was.

## Decisions needed

1. Keep the Admissions website offline until its server is rebuilt. Applicants will need another way to apply.
2. Bring in legal counsel now, because the server holds applicants' restricted data.
3. Give Security Operations the authority to disconnect the machine nobody has claimed.

## Where we stand

- **8 weaknesses are past the deadline**, 3 of them in the most urgent group.
- **4 fixed**, 0 of them confirmed by a scan before the deadline. Monthly scans cannot show
  whether a 2-day or 7-day deadline was met, so urgent fixes need their own scan right after the work.
- **1 may be fixed, but we could not check.**
- **3 machines we cannot vouch for**: the last scan could not check them, or they are missing from our inventory.

| Owner | Overdue | Open, in time | Could not check | Risk accepted |
| --- | --- | --- | --- | --- |
| Central IT | 2 | 1 | 0 | 0 |
| Life Sciences | 2 | 0 | 0 | 1 |
| Admissions | 1 | 0 | 0 | 0 |
| Alumni Office | 1 | 0 | 0 | 0 |
| Library | 1 | 0 | 0 | 0 |
| Nobody (not in inventory) | 1 | 0 | 0 | 0 |
| Human Resources | 0 | 0 | 1 | 0 |

## Most urgent

| Machine | Owner | Days late |
| --- | --- | --- |
| admissions-web | Admissions | 68 |
| library-search | Library | 5 |
| unlisted-10-20-3-99 | Nobody (not in inventory) | 5 |
