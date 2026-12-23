---
name: phone-net-toolkit-lite
description: Free offline basics for phone and network work. Use to calculate a subnet, summarise the SIP messages in a log, read SDP offers and answers, or tidy phone numbers to E.164. Reads local files only and never changes them.
compatibility: Python 3.9+ (standard library only). Works offline.
---

# Phone and network toolkit (lite)

Four small Python 3.9+ tools. Standard library only, nothing is sent anywhere, source files are never
changed, and `--out` writes a new file but never overwrites one.

| Task | Command |
|---|---|
| Subnet details, membership | `python3 scripts/pn_subnet.py 192.0.2.10/27 192.0.2.40` |
| SIP log summary, one line per call | `python3 scripts/pn_summary.py trace.log` |
| Read SDP (codecs, address, hold, keypad tones) | `python3 scripts/pn_sdp.py trace.log` |
| Numbers to E.164 | `python3 scripts/pn_e164.py --country 44 --file numbers.txt` |

## How to use the results
- SIP logs read: Asterisk PJSIP logger, FreeSWITCH sofia trace, Cisco CUBE `debug ccsip messages`,
  and sngrep-style text. Say so if a log gives "no SIP messages found"; do not guess its content.
- Phone numbers show only the last two digits unless the user asks for `--show-numbers`.
  User names that are not numbers are shown as they are.
- E.164 checks shape and prefixes only. It does not prove a number exists or follows a national plan.
  Rows marked `check` need a person. The E.164 table holds full numbers.

## What the full version adds
The full toolkit (paid) adds a call ladder with likely faults, a config compare that hides secrets,
a bandwidth planner, a dial pattern tester and a report over a folder of logs. This lite version does
not find faults: it shows what is in the log.
