#!/usr/bin/env python3
"""Find lost, mis-negotiated or doubled keypad presses (DTMF) in a SIP call capture.

Reads pcap or pcapng files (tcpdump, Wireshark, sngrep). Checks RFC 4733
telephone-event packets in RTP, SIP INFO key presses (application/dtmf-relay
and application/dtmf) and the telephone-event payload types in each leg's SDP.
In-band tones (sounds inside the audio) are not decoded. Python 3.9+ standard
library only. Works offline; sends nothing.

Exit codes: 0 no problems found, 1 problems found, 2 usage error,
3 the file could not be read as a capture.
"""
import argparse
import json
import re
import socket
import struct
import sys
from collections import defaultdict

DIGITS = "0123456789*#ABCD"  # RFC 4733 event codes 0-15
SIP_START = re.compile(rb"^(?:[A-Z]+ \S+ SIP/2\.0\r?\n|SIP/2\.0 \d{3} )")
COMPACT = {"i": "call-id", "f": "from", "t": "to", "v": "via", "m": "contact",
           "c": "content-type", "l": "content-length"}
SIP_PORTS = (5060, 5061)
DUP_WINDOW = 0.05     # identical datagrams this close are loopback copies (-i any)
DOUBLE_WINDOW = 0.15  # same key again this soon is a possible double count
PROBLEM, NOTE = "PROBLEM", "note"


# ---------- capture files
def read_packets(path):
    """Return a list of (time, linktype, frame) for every packet in the file."""
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) >= 24 and data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1",
                                        b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        return _pcap(data)
    if len(data) >= 12 and data[:4] == b"\x0a\x0d\x0d\x0a":
        return _pcapng(data)
    raise ValueError("not a pcap or pcapng file")


def _pcap(data):
    little = data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
    div = 1e9 if data[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
    e = "<" if little else ">"
    linktype = struct.unpack(e + "I", data[20:24])[0]
    out, off = [], 24
    while off + 16 <= len(data):
        sec, frac, caplen, _ = struct.unpack(e + "IIII", data[off:off + 16])
        off += 16
        if off + caplen > len(data):
            raise ValueError("capture is truncated")
        out.append((sec + frac / div, linktype, data[off:off + caplen]))
        off += caplen
    return out


def _pcapng(data):
    out, ifaces, e, off = [], [], "<", 0
    while off + 12 <= len(data):
        if data[off:off + 4] == b"\x0a\x0d\x0d\x0a":  # section header: sets byte order, resets interfaces
            btype = 0x0A0D0D0A
            e = "<" if data[off + 8:off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            ifaces = []
        else:
            btype = struct.unpack(e + "I", data[off:off + 4])[0]
        blen = struct.unpack(e + "I", data[off + 4:off + 8])[0]
        if blen < 12 or off + blen > len(data):
            raise ValueError("capture is truncated")
        body = data[off + 8:off + blen - 4]
        if btype == 0x00000001:  # interface description: linktype and tsresol
            ifaces.append((struct.unpack(e + "H", body[:2])[0], _tsdiv(e, body[8:])))
        elif btype == 0x00000006 and body:  # enhanced packet
            ifid, hi, lo, caplen = struct.unpack(e + "IIII", body[:16])
            link, div = ifaces[ifid] if ifid < len(ifaces) else (1, 1e6)
            out.append(((hi << 32 | lo) / div, link, body[20:20 + caplen]))
        elif btype == 0x00000003 and ifaces:  # simple packet
            caplen = len(body) - 4
            out.append((0.0, ifaces[0][0], body[4:4 + caplen]))
        off += blen
    return out


def _tsdiv(e, opts):
    while len(opts) >= 4:
        code, olen = struct.unpack(e + "HH", opts[:4])
        if code == 0:
            break
        if code == 9 and olen >= 1:  # if_tsresol
            if len(opts) < 5:
                raise ValueError("capture is damaged: if_tsresol option has no value")
            v = opts[4]
            return float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
        opts = opts[4 + olen + (-olen % 4):]
    return 1e6


def _ip_of(linktype, frame):
    """Return the IP packet inside a frame, or None for non-IP or unknown link types."""
    if linktype == 1:  # Ethernet, optionally VLAN tagged
        off = 14
        if frame[12:14] == b"\x81\x00":
            off = 18
        if frame[off - 2:off] != b"\x08\x00":
            return None
    elif linktype == 113:  # Linux cooked capture (tcpdump -i any)
        off = 16
        if frame[14:16] != b"\x08\x00":
            return None
    elif linktype == 276:  # Linux cooked capture v2 (newer tcpdump -i any)
        off = 20
        if frame[0:2] != b"\x08\x00":
            return None
    elif linktype == 101:  # raw IP
        off = 0
    else:
        return None
    return frame[off:]


def skipped_kind(linktype, frame):
    """Name the packet types analyse() cannot read: 'fragment', 'tcp' (SIP port), or None."""
    ip = _ip_of(linktype, frame)
    if ip is None or len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    if ip[9] == 17 and struct.unpack(">H", ip[6:8])[0] & 0x3FFF:
        return "fragment"
    if ip[9] == 6:
        seg = ip[(ip[0] & 15) * 4:]
        if len(seg) >= 4:
            sport, dport = struct.unpack(">HH", seg[:4])
            if sport in SIP_PORTS or dport in SIP_PORTS:
                return "tcp"
    return None


def udp_datagram(linktype, frame):
    """Return (src_ip, sport, dst_ip, dport, payload) for an unfragmented IPv4 UDP packet."""
    ip = _ip_of(linktype, frame)
    if ip is None or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
        return None
    if struct.unpack(">H", ip[6:8])[0] & 0x3FFF:  # fragment: skip (see skipped_kind)
        return None
    udp = ip[(ip[0] & 15) * 4:]
    if len(udp) < 8:
        return None
    sport, dport, ulen = struct.unpack(">HHH", udp[:6])
    return (socket.inet_ntoa(ip[12:16]), sport, socket.inet_ntoa(ip[16:20]), dport,
            udp[8:max(8, min(ulen, len(udp)))])


# ---------- SIP and SDP
def parse_sip(payload):
    if not SIP_START.match(payload):
        return None
    head, _, body = payload.partition(b"\r\n\r\n")
    lines = head.decode("utf-8", "replace").splitlines()
    hdr = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip().lower()
            hdr.setdefault(COMPACT.get(k, k), v.strip())
    first = lines[0].split()
    msg = {"is_response": first[0].startswith("SIP/"), "call_id": hdr.get("call-id", ""),
           "ctype": hdr.get("content-type", "").split(";")[0].strip().lower(),
           "body": body.decode("utf-8", "replace")}
    cseq = hdr.get("cseq", "").split()
    msg["cseq_num"] = int(cseq[0]) if cseq and cseq[0].isdigit() else -1
    msg["cseq_method"] = cseq[1].upper() if len(cseq) > 1 else ""
    if msg["is_response"]:
        msg["status"] = int(first[1]) if len(first) > 1 and first[1].isdigit() else 0
    else:
        msg["method"] = first[0].upper() if first else ""
    return msg


def parse_sdp(text):
    """Return the audio media address (ip, port) and its telephone-event payload types."""
    ip_session = ip_media = port = None
    te, seen_media, in_audio = set(), False, False
    for line in text.splitlines():
        if line.startswith("m="):
            seen_media = True
            in_audio = line.startswith("m=audio ")
            if in_audio and len(line.split()) > 1 and line.split()[1].isdigit():
                port = int(line.split()[1])
        elif line.startswith("c=IN IP"):
            ip = line.split()[-1]
            if in_audio:
                ip_media = ip
            elif not seen_media:
                ip_session = ip
        elif in_audio:
            m = re.match(r"a=rtpmap:(\d+) telephone-event/", line)
            if m:
                te.add(int(m.group(1)))
    if not port:
        return None
    return {"addr": (ip_media or ip_session, port), "te": te}


def sip_dtmf_digit(msg):
    """Return the key from a SIP INFO body, or None if it is not a key press."""
    body = msg["body"]
    if msg["ctype"] == "application/dtmf-relay":
        m = re.search(r"^[ \t]*Signal[ \t]*=[ \t]*(\S)", body, re.M | re.I)
    elif msg["ctype"] == "application/dtmf":
        m = re.search(r"\S", body)
    else:
        return None
    if not m:
        return None
    digit = m.group(1).upper() if m.re.groups else m.group(0).upper()
    return digit if digit in DIGITS else "?"


# ---------- analysis
def analyse(path):
    packets = []
    last_seen = {}
    skipped = defaultdict(int)
    for ts, link, frame in read_packets(path):
        dg = udp_datagram(link, frame)
        if dg is None:
            kind = skipped_kind(link, frame)
            if kind:
                skipped[kind] += 1
            continue
        key = dg
        if key in last_seen and ts - last_seen[key] < DUP_WINDOW:
            last_seen[key] = ts
            continue  # loopback copy from tcpdump -i any
        last_seen[key] = ts
        packets.append((ts,) + dg)

    calls = {}
    addr_call = {}
    sip_seen = 0
    for ts, sip, sport, dip, dport, payload in packets:
        msg = parse_sip(payload)
        if msg is None or not msg["call_id"]:
            continue
        sip_seen += 1
        call = calls.setdefault(msg["call_id"], {
            "endpoints": {}, "offers": [], "answers": [], "info": [], "status": defaultdict(list),
            "first": ts})
        if msg["is_response"]:
            call["status"][(msg["cseq_num"], msg["cseq_method"])].append(msg["status"])
            if msg["cseq_method"] == "INVITE" and 200 <= msg["status"] < 300 and msg["ctype"] == "application/sdp":
                sdp = parse_sdp(msg["body"])
                if sdp:
                    call["answers"].append({"ts": ts, "addr": sdp["addr"], "te": sdp["te"]})
                    call["endpoints"][sdp["addr"]] = sdp["te"]
        elif msg["method"] == "INVITE" and msg["ctype"] == "application/sdp":
            sdp = parse_sdp(msg["body"])
            if sdp:
                call["offers"].append({"ts": ts, "addr": sdp["addr"], "te": sdp["te"]})
                call["endpoints"][sdp["addr"]] = sdp["te"]
        elif msg["method"] == "INFO":
            digit = sip_dtmf_digit(msg)
            if digit:
                call["info"].append({"ts": ts, "digit": digit, "cseq": msg["cseq_num"],
                                     "src": "%s:%d" % (sip, sport)})

    for cid, call in calls.items():
        for addr in call["endpoints"]:
            addr_call[addr] = cid
        call["te_all"] = set().union(*call["endpoints"].values()) if call["endpoints"] else set()
        call["te_all"] |= set().union(*[o["te"] for o in call["offers"]]) if call["offers"] else set()

    # RTP telephone-event packets, grouped into one key press per (flow, SSRC, timestamp)
    groups = {}
    for ts, sip, sport, dip, dport, payload in packets:
        src, dst = (sip, sport), (dip, dport)
        cid = addr_call.get(src)
        if cid is None or addr_call.get(dst) != cid or parse_sip(payload) is not None:
            continue
        if len(payload) < 12 or payload[0] >> 6 != 2:
            continue
        off = 12 + 4 * (payload[0] & 15)
        if payload[0] & 0x10 and len(payload) >= off + 4:
            off += 4 + 4 * struct.unpack(">H", payload[off + 2:off + 4])[0]
        pt = payload[1] & 0x7F
        in_sdp = pt in calls[cid]["te_all"]
        is_unneg_te = (96 <= pt <= 127 and len(payload) == off + 4 and payload[off] < 16)
        if not (in_sdp and len(payload) >= off + 4) and not is_unneg_te:
            continue
        seq, rtp_ts, ssrc = struct.unpack(">HII", payload[2:12])
        ev, flags = payload[off], payload[off + 1]
        dur = struct.unpack(">H", payload[off + 2:off + 4])[0]
        gkey = (cid, src, dst, ssrc, rtp_ts)
        g = groups.get(gkey)
        if g is None:
            g = groups[gkey] = {"cid": cid, "t": ts, "src": src, "dst": dst, "pt": pt,
                                "digit": DIGITS[ev] if ev < 16 else "?", "seqs": set(),
                                "dups": 0, "end": 0, "dur": 0}
        if seq in g["seqs"]:
            g["dups"] += 1
            continue
        g["seqs"].add(seq)
        g["dur"] = max(g["dur"], dur)
        if flags & 0x80:
            g["end"] += 1
    for g in sorted(groups.values(), key=lambda x: x["t"]):
        calls[g["cid"]].setdefault("rtp", []).append(g)

    return {"file": path, "sip_messages": sip_seen, "skipped": dict(skipped),
            "calls": [report(cid, c) for cid, c in calls.items()]}


def fmt(addr):
    return "%s:%d" % addr


def report(cid, call):
    t0 = call["first"]
    rtp = call.get("rtp", [])
    keys = []
    for g in rtp:
        keys.append({"t": round(g["t"] - t0, 3), "digit": g["digit"], "method": "RTP event",
                     "pt": g["pt"], "from": fmt(g["src"]), "to": fmt(g["dst"]),
                     "duration_ms": round(g["dur"] / 8.0), "end_packets": g["end"],
                     "duplicate_packets": g["dups"]})
    for i in call["info"]:
        status = call["status"].get((i["cseq"], "INFO"), [])
        keys.append({"t": round(i["ts"] - t0, 3), "digit": i["digit"], "method": "SIP INFO",
                     "from": i["src"], "status": status[-1] if status else None})
    keys.sort(key=lambda k: k["t"])
    findings = findings_for(call, rtp)
    return {"call_id": cid, "offers": [_leg(o) for o in call["offers"]],
            "answers": [_leg(a) for a in call["answers"]], "key_presses": keys,
            "findings": findings}


def _leg(x):
    return {"media": fmt(x["addr"]), "telephone_event_pts": sorted(x["te"])}


def findings_for(call, rtp):
    out = []
    for o in call["offers"]:
        if not o["te"]:
            continue
        ans = [a for a in call["answers"] if a["ts"] >= o["ts"]]
        if ans and not ans[0]["te"]:
            out.append((PROBLEM, "the answer removed telephone-event (offered PT %s, answered none): "
                        "RFC 4733 keys cannot be negotiated; key presses fall back or are lost"
                        % ", ".join(map(str, sorted(o["te"])))))
    mism = defaultdict(int)
    for g in rtp:
        dst_te = call["endpoints"].get(g["dst"], set())
        if not dst_te:
            mism[("none", g["src"], g["dst"], g["pt"])] += 1
        elif g["pt"] not in dst_te:
            mism[("pt", g["src"], g["dst"], g["pt"], tuple(sorted(dst_te)))] += 1
    for k, n in mism.items():
        if k[0] == "none":
            out.append((PROBLEM, "%s sends key presses as RTP PT %d (%d event(s)) but %s declared no "
                        "telephone-event in its SDP" % (fmt(k[1]), k[3], n, fmt(k[2]))))
        else:
            out.append((PROBLEM, "%s sends key presses as RTP PT %d (%d event(s)) but %s declared "
                        "telephone-event PT %s: payload type mismatch, the far end drops them"
                        % (fmt(k[1]), k[3], n, fmt(k[2]), ", ".join(map(str, k[4])))))
    no_end = [g for g in rtp if g["end"] == 0]
    if no_end:
        out.append((PROBLEM, "%d key press(es) had no end-of-event packet (digits %s): cut short or "
                    "not recognised" % (len(no_end), "".join(sorted({g["digit"] for g in no_end})))))
    few_end = [g for g in rtp if g["end"] in (1, 2)]
    if few_end:
        out.append((NOTE, "%d key press(es) had only 1-2 end-of-event packets; RFC 4733 sends 3, "
                    "so loss on the path can drop a press" % len(few_end)))
    dups = sum(g["dups"] for g in rtp)
    if dups:
        out.append((NOTE, "%d duplicate RTP packet(s) inside key presses (same sequence number)" % dups))
    for a, b in zip(rtp, rtp[1:]):
        if a["digit"] == b["digit"] and a["src"] == b["src"] and 0 < b["t"] - a["t"] < DOUBLE_WINDOW:
            out.append((NOTE, "digit %s appears twice within %d ms from %s: possible double count"
                        % (a["digit"], DOUBLE_WINDOW * 1000, fmt(a["src"]))))
            break
    for i in call["info"]:
        st = call["status"].get((i["cseq"], "INFO"), [])
        if not st:
            out.append((PROBLEM, "SIP INFO key press '%s' got no reply: lost on the path or ignored "
                        "by the far end" % i["digit"]))
            break
    codes = {s for i in call["info"] for s in call["status"].get((i["cseq"], "INFO"), []) if s >= 300}
    for code in sorted(codes):
        hint = " (far end does not take INFO keys: switch the DTMF mode)" if code in (415, 405, 501) else ""
        out.append((PROBLEM, "SIP INFO key press rejected with %d%s" % (code, hint)))
    if rtp and call["info"]:
        out.append((NOTE, "key presses use both RTP events and SIP INFO in this call: the phone or "
                    "PBX is switching methods"))
    if not call["te_all"] and not call["info"]:
        out.append((NOTE, "no out-of-band method negotiated (no telephone-event, no SIP INFO): "
                    "digits may be in-band tones, which this checker does not decode"))
    elif call["te_all"] and not rtp and not call["info"]:
        out.append((NOTE, "telephone-event negotiated but no key presses seen: the capture may not "
                    "cover them"))
    return out


def print_report(result, out):
    total = problems = 0
    for c in result["calls"]:
        total += len(c["key_presses"])
        problems += sum(1 for lvl, _ in c["findings"] if lvl == PROBLEM)
    out.write("Capture: %s  (%d SIP messages, %d call(s), %d key press(es), %d problem(s))\n"
              % (result["file"], result["sip_messages"], len(result["calls"]), total, problems))
    for n, c in enumerate(result["calls"], 1):
        out.write("\nCall %d: %s\n" % (n, c["call_id"][:80]))
        for o in c["offers"]:
            out.write("  offer  %s  telephone-event PT %s\n" % (o["media"], _pts(o)))
        for a in c["answers"]:
            out.write("  answer %s  telephone-event PT %s\n" % (a["media"], _pts(a)))
        out.write("  key presses:\n")
        if not c["key_presses"]:
            out.write("    none seen\n")
        for k in c["key_presses"]:
            if k["method"] == "RTP event":
                out.write("    %8.3fs  %s  RTP PT %d %s -> %s  %d ms, end packets %d\n"
                          % (k["t"], k["digit"], k["pt"], k["from"], k["to"],
                             k["duration_ms"], k["end_packets"]))
            else:
                out.write("    %8.3fs  %s  SIP INFO from %s  reply %s\n"
                          % (k["t"], k["digit"], k["from"], k["status"] or "none"))
        out.write("  findings:\n")
        if not c["findings"]:
            out.write("    none\n")
        for lvl, text in c["findings"]:
            out.write("    %s: %s\n" % (lvl, text))


def _pts(leg):
    return ", ".join(map(str, leg["telephone_event_pts"])) or "none"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find lost or mis-negotiated keypad presses in a SIP capture.")
    ap.add_argument("capture", help="pcap or pcapng file")
    ap.add_argument("--json", action="store_true", help="print JSON instead of the report")
    args = ap.parse_args(argv)
    try:
        result = analyse(args.capture)
    except (OSError, ValueError, struct.error) as exc:
        sys.stderr.write("dtmf_check: cannot read %s: %s\n" % (args.capture, exc))
        return 3
    if args.json:
        json.dump(result, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print_report(result, sys.stdout)
    if any(lvl == PROBLEM for c in result["calls"] for lvl, _ in c["findings"]):
        return 1
    why = []
    if not result["sip_messages"]:
        why.append("no SIP over UDP was decoded")
    if result["skipped"].get("fragment"):
        why.append("%d fragmented packet(s) were skipped" % result["skipped"]["fragment"])
    if result["skipped"].get("tcp"):
        why.append("%d SIP-over-TCP packet(s) were not decoded" % result["skipped"]["tcp"])
    if why:
        sys.stderr.write("dtmf_check: not fully checked (%s); this is not a clean result\n" % "; ".join(why))
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
