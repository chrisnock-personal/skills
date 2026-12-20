---
name: sip-troubleshooting
description: Diagnose SIP and VoIP call faults such as calls that fail or will not connect, one-way or no audio, choppy or robotic audio, calls dropping mid-call, registration failures and echo. Follows a symptom-led method (signalling first, then media), reads packet captures with a bundled stdlib Python checker that flags NAT/SDP address problems, one-way RTP, codec mismatches, missing ACKs, packet loss, jitter and DSCP marking, and explains SIP response codes. Use when someone reports bad or failing phone calls on a PBX, SBC, SIP trunk or softphone, or shares a pcap of a call.
license: MIT
compatibility: Python 3.9+ for the capture checker. tcpdump, sngrep or Wireshark help but are optional. SIP over UDP is decoded; SIP over TLS needs the system's own logs.
---

# SIP and VoIP troubleshooting

Find out why calls fail or sound bad, with evidence, before changing anything.

## When to use

- "Calls won't connect", "I get a busy/fast busy", "the trunk is down"
- "I can hear them but they can't hear me" (one-way audio), or silence both ways
- Choppy, robotic or delayed audio; echo
- Calls drop at the same point (often about 30 seconds, or after a few minutes)
- Phones or trunks will not register
- Someone hands you a `.pcap`/`.pcapng` of a call

## The method

1. **Name the symptom** exactly: won't connect, one-way audio, no audio, choppy, drops mid-call, echo.
2. **Scope it:** one user, one site or everyone? Inbound, outbound or both? One destination or all?
3. **Ask what changed:** config pushes, firmware, firewall or router changes, new ISP. Most faults follow a change.
4. **Split signalling from media.** SIP (call setup) and RTP (the audio) take different paths and ports. A call that rings and answers but has bad audio is a media problem, not a SIP one.
5. **Gather evidence:** a capture of a failing call, PBX/SBC logs, RTCP stats.
6. **Walk the path:** phone, LAN, router/NAT/firewall, SBC or PBX, carrier. Find the hop where it breaks.

## Get a capture

Capture on the PBX/SBC or the phone's network, make one failing call, then stop.

```bash
sudo tcpdump -i any -s 0 -w /tmp/call.pcap 'udp port 5060 or udp portrange 10000-20000'
```

- `-i any` on a call between two programs on the same host captures each loopback packet twice. The checker drops copies seen within 50 ms that differ only in their checksums (filled in on the way in, not on the way out) and says how many.
- Use the system's real RTP range. Asterisk/FreePBX default to 10000-20000, many phones and Cisco use 16384-32767. If unsure, capture `udp` only.
- `sngrep` shows live SIP ladders in a terminal and can save a pcap.
- If SIP runs over TLS (port 5061) the capture cannot be read. Use the PBX/SBC's own SIP debug logs instead (for example `asterisk -rx 'pjsip set logger on'`).
- Captures contain phone numbers and may contain audio. Treat them as personal data. Do not upload them anywhere without the owner's consent.

## Run the checker

`scripts/sip_pcap_check.py` reads pcap or pcapng with the Python standard library only.

```bash
python3 scripts/sip_pcap_check.py /tmp/call.pcap           # full report with a SIP ladder per call
python3 scripts/sip_pcap_check.py /tmp/call.pcap --brief   # no ladder
python3 scripts/sip_pcap_check.py /tmp/call.pcap --json    # for further processing
```

For each call it prints the message ladder, the result (answered, failed with a code, who sent BYE and when), every RTP stream with codec, packets, loss, jitter and DSCP, then findings.

| Exit code | Meaning |
|---|---|
| 0 | No problems found |
| 1 | At least one PROBLEM finding |
| 2 | Usage error |
| 3 | File is not a readable pcap/pcapng, or nothing was fully checked (no SIP over UDP decoded, fragmented or SIP-over-TCP packets skipped) |

What it flags:

- **PROBLEM** private media address in SDP while SIP came from a public address, and no audio reaches that side (classic NAT fault). If the far end sends RTP back to where the phone's RTP comes from (symmetric RTP, "latching"), audio works and this is only a note.
- **PROBLEM** one-way audio (RTP toward one side only) or no RTP at all on an answered call. When one side sent nothing from its SDP or SIP address, it says so and lists RTP in the capture that no call claimed, since media may leave from another address (a separate media server).
- **PROBLEM** RTP payload type not offered in the SDP (codec mismatch), or SRTP on one side only
- **PROBLEM** failed call, with its likely cause
- **PROBLEM** INVITE retransmitted with no reply, or 200 OK repeated on one hop with no ACK
- **PROBLEM** 408/481 to a re-INVITE, UPDATE or OPTIONS once the call was up (dialog lost), loss of 1% or more, jitter of 30 ms or more
- **note** a re-INVITE rejected with another code (hold, transfer or codec change failed; the call stays up), 408/481 to a BYE (both sides hung up at once)
- **note** RTP not marked DSCP 46 (EF), long gaps in RTP, fragmented UDP, half the SDP missing, duplicate packets dropped

A clean report does not prove the network is healthy: it only covers what the capture saw. Say where the capture was taken when you report.

## Symptom playbooks

### Call will not connect

Check SIP first: was the INVITE sent, did it arrive, what came back?

| Response | Usual meaning | Check |
|---|---|---|
| no reply, INVITE repeated | Not reaching the far end | Firewall, wrong IP/port, DNS for the SIP domain, routing |
| 401/407 then nothing | Auth challenge not answered | Credentials on the phone or trunk |
| 403 | Forbidden | Credentials, IP allow-list on the trunk, outbound calling rules |
| 404 / 484 | Number not found or incomplete | Dial plan, number format (E.164, prefixes) |
| 408 | Timeout | Next hop down or unreachable |
| 480 | Temporarily unavailable | Endpoint offline or not registered |
| 486 / 600 / 603 | Busy or declined | Usually genuine |
| 487 | Request terminated | Normal when the caller hangs up while ringing |
| 488 | Not acceptable here | No common codec, or SRTP offered to a non-SRTP side |
| 503 | Service unavailable | No trunk/route available, server overloaded, or carrier down |

Also check registration (is the endpoint registered?), SIP ALG on the router (it rewrites SIP and often breaks it: turn it off), and DNS (`dig +short _sip._udp.example.com SRV`).

### One-way audio

Almost always NAT or firewall. Signalling worked, so look at the SDP.

- Compare the `c=` address and `m=audio` port in the INVITE and the 200 OK with where packets actually come from. A private address (10.x, 172.16-31.x, 192.168.x, 100.64.x) sent across the internet is the usual cause.
- Fixes: set the PBX's external/public address and local networks (FreePBX: Asterisk SIP Settings), anchor media on the SBC, use STUN, disable SIP ALG.
- Check the firewall allows the RTP range both ways, and that RTP is not leaving through a different interface or NAT rule than SIP.
- Capture on both sides if you can: is the RTP leaving the sender? Is it arriving at the receiver?

### No audio both ways

- Codec mismatch (488, or a payload type not in the SDP)
- RTP ports blocked in both directions
- Private address in the SDP on both legs
- SRTP on one side only
- Media anchored on an SBC/PBX interface that is down

### Choppy or robotic audio

- Loss: 1-2% is already audible. Check interface errors and drops on every hop (`ip -s link`, switch port counters).
- Jitter above about 30 ms: congestion. Check uplinks and the WAN edge.
- QoS: RTP should be marked DSCP EF (46) and SIP CS3 (24). Markings only help where links are congested, and only if the network trusts them.
- CPU load on the PBX or phone; transcoding is expensive.
- Bandwidth: G.711 is about 87 kbps per call each way with headers; G.729 about 31 kbps.

### Calls drop mid-call

- **Drops at about 32 seconds:** the 200 OK is retransmitted because the ACK never arrives. Check NAT, the Contact header and Record-Route. The checker flags this.
- **Drops at a fixed longer interval (for example 15 or 30 minutes):** session timers. A re-INVITE or UPDATE refresh got 408/481 or no answer.
- **Drops after a quiet spell:** the firewall's UDP NAT binding expired. Send SIP keepalives (OPTIONS or CRLF) more often than the timeout, or raise the timeout.
- **RTP timeout:** the PBX/SBC hangs up when no RTP arrives for N seconds. Often caused by hold or one-way audio.
- Look at who sent the BYE: it tells you which side gave up.

### Echo

- Acoustic echo: the far-end speaker is picked up by its microphone. Handset, headset or echo-cancellation settings.
- Hybrid echo: analogue/PSTN gateway impedance. Gateway settings.
- High latency makes small echo noticeable. One-way delay above about 150 ms is noticeable; above 400 ms is unusable.

## Quality reference

| MOS | Quality |
|---|---|
| 4.0-5.0 | Excellent |
| 3.5-4.0 | Good |
| 3.0-3.5 | Fair, noticeable degradation |
| below 3.0 | Poor, complaints expected |

RTCP reports (and Wireshark: Telephony > RTP > RTP Streams > Analyze) give loss, jitter and round-trip delay per stream.

## Other tools

| Tool | Use |
|---|---|
| Wireshark | Filter `sip \|\| rtp`; Telephony > VoIP Calls > Flow Sequence for the ladder; RTP Stream Analysis for jitter and loss |
| tshark | `tshark -r call.pcap -Y sip` on a server without a GUI |
| sngrep | Live SIP ladders in a terminal |
| SIPp | Generate test calls or load |
| PBX logs | Asterisk/FreePBX `asterisk -rvvv` and the full log; vendor traces on CUCM, Avaya, SBCs |

## Reporting

Give the user:

1. The symptom and scope you confirmed
2. Where the capture was taken
3. What the evidence shows, quoting the response code, SDP addresses or stream stats
4. The most likely cause, and the one change to try first
5. How to confirm the fix: one test call, captured and checked again

Do not change PBX, firewall or router settings without the owner's go-ahead. Do not place test calls to outside numbers without permission.

## Limits

- The checker decodes SIP over UDP only. SIP over TCP, TLS or WebSocket is skipped, and so are IPv6 packets with extension headers and fragmented UDP (it counts the fragments).
- It looks at the first audio stream in each SDP. Video and multiple audio streams are ignored.
- It cannot hear audio quality. Loss and jitter are computed from sequence numbers and timestamps at the capture point only.
- B2BUA systems (most PBXs) give each leg its own Call-ID, so one phone call shows as two calls.
- It keeps the last SDP from each side. If a re-INVITE moves media near the end of the capture, RTP to the old address may show as one-way audio.
- Which side hung up comes from the From tag of the BYE; captures without tags fall back to addresses.
