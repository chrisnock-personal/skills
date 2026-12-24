---
name: incident-report
description: Turns logs from a Linux or phone-system outage into one timeline and a blameless incident report draft, offline. Reads syslog, journalctl, Asterisk, FreeSWITCH, Cisco IOS and Kamailio-style syslog lines across time zones, points every event to its source line, flags clocks that look wrong, keeps evidence apart from guesswork and hides numbers, addresses and secrets. Use after an outage when a team or customer needs an explanation.
license: MIT
compatibility: Python 3.9+ (standard library only). No network. Reads copies of log files and changes nothing.
---

# Incident report from logs

## Before anything
1. Ask what broke, and when it started, was noticed and was fixed. **Leave unknown times unknown.**
2. Get copies of the logs from every machine involved, covering the outage and the hour before.
3. Ask each machine's time zone, and the year for logs that do not state one. Do not guess them.

## Run it
```bash
python3 scripts/incident.py pbx.log system.log router.log \
  --zone Europe/London --file-zone router.log=UTC --year 2026 \
  --started "2026-03-04 09:12" --fixed "2026-03-04 09:40" --out report.md
```
`journalctl -o short-iso` or `-o json` output is best. `--since` and `--until` narrow a long log.
`--out-zone` sets the zone shown (UTC by default).

## Writing the report
- The timeline quotes the logs. Keep each `[log-N:line]` reference.
- "Possible leads" are timing only. Never turn one into a cause unless the user confirms it, and then
  write who confirmed it.
- Never fill in a time, cause, impact or action that no one has given you. Write "not known".
- Read the **Clocks** section before trusting the order of events from different machines.
- A line is picked up by its wording. A quiet log is not proof that nothing happened.

## Before sharing
By default phone numbers keep two digits; IP and MAC addresses, SIP addresses, e-mail addresses,
common domain names and syslog machine names are replaced, and recognised secrets are hidden.
**Personal names, unusual host names and secrets under unusual setting names can remain.** Read the
report before sending it. `--internal` keeps numbers and addresses for your own team.
