---
name: voice-ready-network-audit
description: Check whether a network is ready for IP phones and softphones, from packet captures (near and far) and pasted router or firewall configs. Use when calls break up, one-way audio starts, or someone asks if a network is ready for voice. Checks DSCP marking (EF audio, CS3/AF31 signalling) per direction and where it is lost, SIP ALG rewriting by comparing sent and received messages, UDP/NAT timeouts shorter than the keepalive or registration interval, voice VLAN, and RTP loss and jitter (RFC 3550). Read-only and offline. Each result is fine, needs work, or could not be checked.
compatibility: Python 3.9+ (standard library only). Reads classic pcap and pcapng captures (Ethernet, raw IP, Linux cooked) and text configs. No network access.
---

# Voice-ready network audit

Tell an IT admin whether the network will carry voice well, and exactly what to fix first. Nothing is sent to the network and no device is changed.

## Before anything

1. **Ask for what you need**: a capture near the phones, a capture at the far end for the same calls (optional), and the router or firewall config as text. Note the phone's keepalive and registration intervals if known.
2. **Captures are pcap or pcapng** (Wireshark's default, and `tcpdump -w`, including `tcpdump -i any`). Ethernet, raw IP and Linux cooked link types. IPv4 only; IPv6 packets are counted as skipped. A capture cut short by a snap length is read, but its SIP messages are "could not be checked" because the full message is missing.
3. **Never ask for passwords or keys.** Configs with secrets should have them removed before they are shared.
4. For signalling-only trouble (registration, transfers, SIP over TCP) use the public `sip-troubleshooting` skill. For large packets or silent drops, use `mtu-blackhole-finder`.

## Run it

```bash
python3 scripts/audit.py --near phones.pcap --far trunk.pcap \
  --config edge-router.txt --family nftables --keepalive 30 --voice-vlan 20 -o report.md
python3 scripts/audit.py --near phones.pcap --sip-sent sent.txt --sip-recv received.txt
```

| Option | Use it for |
|---|---|
| `--near`, `--far` | captures; the same call seen at both ends is compared |
| `--sip-sent FILE --sip-recv FILE` | one SIP message as sent and as received, when no far capture exists |
| `--config FILE` (repeat) | router or firewall config text |
| `--family nftables\|ios\|routeros` | if detection fails; otherwise detected |
| `--keepalive SEC`, `--register SEC` | the phone's NAT keepalive and registration refresh |
| `--voice-vlan N` | the VLAN the phones should use |
| `--clock 8000` | RTP clock rate for jitter; default is estimated from each stream (8 to 90 kHz) and the stream is "could not be checked" if no common rate fits |
| `--json`, `-o FILE` | machine output, or a new report file (never overwrites) |

Exit code: 0 all fine, 1 something needs work, 3 something could not be checked, 2 wrong use. **Never report 3 as fine.**

## What each check means

| Check | Rule | Verdict |
|---|---|---|
| DSCP audio | RTP should be EF (46) on every packet | fine if all EF; needs work otherwise |
| DSCP signalling | SIP should be CS3 (24) or AF31 (26) | same |
| Marking between captures | share of EF per stream (SSRC) at near against far; a drop of more than 5 points is lost | needs work; the hop in between is not named, only the segment. Nothing to compare when near had no EF |
| SIP ALG | sent and received messages compared (Via, Contact, SDP c= and m=, Content-Length, headers) | see below |
| Loss and jitter | RFC 3550 loss and jitter (appendix A.8); jitter peak and mean both reported | needs work above 1% loss, 5% loss in any 5 s window, or 30 ms jitter peak |
| UDP/NAT timeout | config timeout shorter than the keepalive (or registration, if no keepalive); equal is fine | needs work |
| SIP helper or ALG | helper or inspection enabled in the config; `no` lines and comments are not counted | needs work; off is fine |
| Voice VLAN | audio on another VLAN than `--voice-vlan` | needs work |

### How SIP ALG is judged

- **Needs work:** damage no honest proxy causes, such as Content-Length that no longer matches the body, or a header that vanished.
- **Could not be checked:** Contact, SDP `c=`/`m=`, Call-ID, the body, or the sent-by or branch of a Via changed. A SIP ALG, a proxy and an SBC (a back-to-back user agent) make the same change, so the capture cannot tell them apart. To settle it, turn the ALG off on the router and send the same call again, or ask the SBC vendor what it rewrites.
- **Fine:** only a Via added on top by a hop, or `received=` and `rport=` added to the original Via (RFC 3261 section 16.6, RFC 3581).

### Jitter and loss corrections

- Sequence wrap at 65536 is handled. A jump larger than 3000 restarts the stream, and the stream is "not checked".
- Duplicates are counted but are not loss.
- Reordered packets are counted and kept out of the jitter sum, so they do not look like delay.
- RTP-shaped packets count as audio only when they form a stream: the same addresses, ports and SSRC, at least 10 packets, with sequence numbers that step forward. DNS and other look-alikes are left out.
- SIP messages are paired by Call-ID, CSeq and method or response code, each used once, so a REGISTER with a login is compared with its own pair.
- The report shows the jitter peak and the mean. A short burst of jitter or loss is not hidden by a long call's average.
- A marker bit after a contiguous sequence (silence suppression, RFC 3551 section 4.1) resets the timing reference, so the silence is not counted as jitter.
- Streams under 50 packets are "not checked".

## Config families

| Family | Basis | Tested |
|---|---|---|
| nftables and conntrack sysctl | Linux netfilter | text sample in the tests; not run on a live host |
| Cisco IOS-style command lines | documentation-only sample | not tested on a device (examples only) |
| MikroTik RouterOS-style command lines | documentation-only sample | not tested on a device (examples only) |

Any other family is "not recognised" and not guessed. A setting that is not in the text is "not in config", never off or fine.

## Report

Lead with what needs work and the priority fixes in order, then what could not be checked and why. Propose changes; do not make them. Changing a router or firewall rule needs the owner's yes, and a change to the live phone network should be tested in a quiet hour.

## Limits

- pcap and pcapng, IPv4 only. UDP RTP and SIP are read. SIP over TCP and TLS is counted for DSCP but not analysed.
- Sender timestamps are read from RTP, not from an SDP `rtpmap`; the clock rate is estimated from the stream.
- A Linux timeout pair (one-way and stream) is read with the stream value, which applies when both sides send; the one-way value is shown in the report.
- RTP is found by its header shape (a heuristic). Encrypted media (SRTP) can be recognised as RTP but its loss and jitter are still measured from headers, which is correct for loss and timing.
- It cannot see the phone's own jitter buffer, codecs, call quality scores (MOS), or hops it was not given a capture or config for.
- Config checks read text. They do not know the running state of a device.
