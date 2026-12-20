---
name: keypad-tone-troubleshooting
description: Diagnose lost, ignored or doubled keypad presses (DTMF) on SIP calls, such as IVR menus that do nothing when a caller presses 1, PIN entry that fails, or keys that only work sometimes. Reads a packet capture with a bundled stdlib Python checker that compares RFC 4733 telephone-event packets, SIP INFO key presses and in-band tones, and flags telephone-event payload-type mismatches between the two legs of a call, answers that drop telephone-event, truncated or duplicated events, and SIP INFO that got no reply. Use when someone reports that keypresses are not recognised on a PBX, SBC, SIP trunk, IVR or contact centre, or shares a pcap of a call where digits were pressed.
license: MIT
compatibility: Python 3.9+ for the capture checker, standard library only. tcpdump, sngrep or Wireshark help capture but are optional. Checks SIP and RTP over UDP. SIP over TLS or TCP, and in-band tones (sounds inside the audio), cannot be decoded from the capture.
---

# Keypad tone (DTMF) troubleshooting

Find out why keypresses are lost or misread, from the capture, before changing configuration.

## When to use

- "Pressing 1 does nothing", "the IVR skips my choice", "PIN entry fails"
- Keys work on some phones or trunks but not others
- Digits arrive doubled (menu jumps two levels) or cut short
- A call transferred or routed through a carrier stops taking keys
- Someone hands you a `.pcap` or `.pcapng` of a call where digits were pressed

## The three ways digits travel

| Method | How it travels | Where it fails |
|---|---|---|
| RFC 4733 telephone-event | RTP packets with payload type negotiated in SDP (usually 101 or 96) | Payload type not agreed on both legs, dropped at a transcoder, end packets lost |
| SIP INFO | SIP message with `application/dtmf-relay` or `application/dtmf` body | INFO not allowed through a proxy or SBC, rejected with 415, or no 200 OK |
| In-band | The tone is part of the audio | Compressed codecs such as G.729 can distort it; not decodable from a capture here |

## The method

1. **Name the symptom:** no response to a key, wrong key, doubled key, or only some keys.
2. **Scope it:** which phone, trunk or route; inbound or outbound; every menu or one.
3. **Ask what changed:** a new trunk, codec change, SBC or firewall change, transfer or forwarding.
4. **Take a capture** of one call where the keys were pressed (see below).
5. **Run the checker** and read the findings against the table below.
6. **Confirm** with one test call, captured and checked again.

## Get a capture

Capture on the PBX/SBC, or on the phone's network, while you press the keys, then stop.

```bash
sudo tcpdump -i any -s 0 -w /tmp/keys.pcap 'udp port 5060 or udp portrange 10000-20000'
```

- Use the real RTP range of the system. If unsure, capture `udp` only.
- `-i any` on one host records each loopback packet twice; the checker drops identical copies within 50 ms.
- SIP over TLS (port 5061) cannot be read here. Use the PBX/SBC's SIP debug log instead.
- Captures contain phone numbers and PINs may be in them. Treat them as personal data and do not share them without consent.

## Run the checker

`scripts/dtmf_check.py` reads pcap or pcapng with the Python standard library only.

```bash
python3 scripts/dtmf_check.py /tmp/keys.pcap          # report per call
python3 scripts/dtmf_check.py /tmp/keys.pcap --json   # for further processing
```

For each call it shows the telephone-event payload types each side declared in its SDP, every key press it saw (digit, method, payload type, duration, end packets, or the SIP INFO reply), then the findings.

| Exit code | Meaning |
|---|---|
| 0 | No problems found |
| 1 | At least one PROBLEM finding |
| 2 | Usage error |
| 3 | File is not a readable pcap/pcapng, or nothing was fully checked (no SIP over UDP decoded, fragmented or SIP-over-TCP packets skipped) |

## What the findings mean

| Finding | Likely cause | Fix to try first |
|---|---|---|
| **PROBLEM** payload type mismatch (sends PT X, far end declared Y) | Each side picked a different number for telephone-event | Align the telephone-event payload type on the PBX/SBC, or let the PBX pass the answer's value through unchanged |
| **PROBLEM** answer removed telephone-event | The answering side or a proxy stripped it from the 200 OK | Enable RFC 4733 (named "DTMF", "rfc2833" or "telephone-event") on the answering side and the SBC |
| **PROBLEM** declared no telephone-event but keys sent | The far end never offered RFC 4733 | Enable RFC 4733 on the far end, or set the sender to SIP INFO |
| **PROBLEM** no end-of-event packet | Key cut short, or end packets lost | Check loss on the path; check the phone's key duration setting |
| **PROBLEM** SIP INFO got no reply | INFO lost, or the far end ignored it | Check the route and the proxy for INFO; retry with RFC 4733 |
| **PROBLEM** SIP INFO rejected with 415, 405 or 501 | The far end does not take INFO keys | Switch the sender to RFC 4733 |
| **note** duplicate RTP packets | Normal retransmission of event packets, or a network copy | Only a concern if the digit also doubled |
| **note** possible double count | Same digit within 150 ms from one side | Check whether the phone sent two presses or the trunk duplicated them |
| **note** only 1-2 end packets | RFC 4733 sends three; a loss could drop a press | Check loss on the path |
| **note** both RTP and SIP INFO | The phone switches methods mid-call | Pick one method for the phone or route |
| **note** no out-of-band method | Digits may be in-band tones | Check the codec and transcoding; not decoded here |

## Reporting

Give the user:

1. The symptom and scope you confirmed
2. Where the capture was taken and which key presses it shows
3. The evidence: payload types from each SDP, the SIP reply codes, the findings
4. The most likely cause and the one setting to change first
5. How to confirm: one test call with keys pressed, captured and checked again

Do not change PBX, SBC or phone settings without the owner's go-ahead. Do not place test calls to outside numbers without permission.

## Limits

- Decodes SIP and RTP over UDP only. Unfragmented IPv4 is read; fragments are skipped.
- Reads the telephone-event payload types from the audio section of each SDP only; ICE and multiple audio streams are not followed.
- Cannot hear tones. In-band digits are reported as not checked.
- Per-call matching uses the media address and port from the SDP; calls reusing the same address and port can be mixed up.
- A clean report only covers what the capture saw. State where the capture was taken.
