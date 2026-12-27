# Investigation: admissions-web and sso-gateway

All times are UTC. The logs and addresses are made up.

## Timeline

| Time | From | To | What the log shows | ATT&CK technique | Reported address |
| --- | --- | --- | --- | --- | --- |
| 2026-12-09 11:00:00 | 203.0.113.40 | sso-gateway | Failed logins to 29 accounts within 30 minutes | T1110.003 Password Spraying | 203.0.113.40: Made-up partner alert 2026-12-08 |
| 2026-12-09 11:15:20 | 203.0.113.40 | sso-gateway | Successful login as user043 from the same address | T1078 Valid Accounts | 203.0.113.40: Made-up partner alert 2026-12-08 |
| 2026-12-09 13:58:11 | 203.0.113.66 | admissions-web | Request matching CVE-2024-4577, answered 403 (server blocked it) | T1190 Exploit Public-Facing Application |  |
| 2026-12-09 14:02:37 | 203.0.113.66 | admissions-web | Request matching CVE-2024-4577, answered 200 (server accepted the request) | T1190 Exploit Public-Facing Application |  |
| 2026-12-09 14:06:06 | 10.20.1.10 | 198.51.100.77 | 111 contacts, one about every 297 seconds | T1071.001 Web Protocols | 198.51.100.77: Made-up partner alert 2026-12-08 |
| 2026-12-09 19:41:05 | 10.20.1.10 | 198.51.100.77 | 1.85 GB sent in one connection | T1041 Exfiltration Over C2 Channel | 198.51.100.77: Made-up partner alert 2026-12-08 |

## Link to known weaknesses

- admissions-web had CVE-2024-4577 overdue: first seen 2026-10-05, due 2026-10-07, 68 days late.

## What this supports

- **Likely:** admissions-web was broken into. An exploit request was accepted, regular contact with a reported
  address began minutes later, and 1.85 GB went to that same address.
- **Likely:** the password of user043 was guessed. A login succeeded during the password spraying.
- **Not shown:** that the two are connected. They came from different addresses.
- **Not shown:** what was sent. Network flow logs record size, not content.
- **Not shown:** that the exploit ran. A 200 answer means only that the server replied. Server process logs
  or a disk image would settle it.

## Next steps

1. Isolate admissions-web without switching it off, so its memory can be captured.
2. Block both reported addresses and 203.0.113.66, then search all logs for them.
3. Reset the password of user043, end its sessions and review what it opened.
4. Rebuild the server with patched PHP. Do not only patch it, since an intruder may have left a way back in.
5. Ask legal counsel whether applicants must be told.

## Set aside as expected

| Rule | From | To | Why |
| --- | --- | --- | --- |
| beacon | 10.20.1.13 | 192.0.2.20 | Library catalogue checks its vendor for updates every 5 minutes |
| large-upload | 10.20.2.13 | 192.0.2.50 | Nightly off-site backup |
| web-exploit | 10.20.9.5 | admissions-web | Security Operations' own vulnerability scanner |

Log lines that could not be read: 0.

## Evidence collected

| File | SHA-256 |
| --- | --- |
| admissions-web_access.log | `183447af92e3b262196d30e380180adbe52530b3e3938498b640e4edc96821ee` |
| network_flows.jsonl | `020f11ae5b6c816d5ba48a4e2337aacce8effe0c84947771e028bd60f868c777` |
| sso-gateway_logins.jsonl | `4e70a3bf877ec3eb40b8c2421af30a262fd3b827a8e3a79a1cf8ed7d3165ee0a` |
