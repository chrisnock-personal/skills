---
name: sip-trace-cleaner
description: Prepares a SIP text log for sharing with a vendor or support forum. Replaces phone numbers, names, host names, addresses and Call-IDs with consistent fake ones, keeps the call flow and codecs, drops passwords, custom headers and free text, and lists what was replaced and dropped. Offline. Text logs only, not packet captures or audio. Never promises a file is clean.
license: MIT
compatibility: Python 3.9+ (standard library only). No network.
---

# SIP trace cleaner

## Run

```
python3 scripts/clean_trace.py pbx.log -o pbx-shareable.log
```

It keeps only what it has a rule for. Log lines outside SIP messages are dropped (only the time of day is kept), and so are unknown headers, non-SDP bodies and SDP lines without a rule. It writes nothing if an original value is still found in the result, and it never overwrites a file.

## Then

1. Show the user the printed summary.
2. Read the output and tell the user to read it too. Never call it clean or safe.
3. Keep the original private.

## Packet captures and audio

This skill does not read them and cannot blank audio. For captures, suggest an existing open-source tool such as [mcx-anonymizer](https://github.com/UIMS-EU/mcx-anonymizer) (GPL-3.0, early preview, zeroes media) and say that we have not tested it.

## What stays visible

Methods, response codes, timing, ports, codecs, CSeq numbers and how often each party appears.
