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
