#!/usr/bin/env python3
"""Summarise SIP calls and RTP streams in a packet capture and flag common VoIP faults.

Reads pcap or pcapng files (tcpdump, Wireshark, sngrep). Python 3.9+ standard
library only. Decodes SIP over UDP; SIP over TCP or TLS is not decoded.

Exit codes: 0 no problems found, 1 problems found, 2 usage error,
3 the file could not be read as a capture.
"""
import argparse
import datetime
import ipaddress
import json
import re
import struct
import sys
from collections import Counter, defaultdict, deque

# Static RTP payload types (RFC 3551): name and clock rate.
STATIC_PT = {0: ("PCMU", 8000), 3: ("GSM", 8000), 4: ("G723", 8000), 8: ("PCMA", 8000),
             9: ("G722", 8000), 13: ("CN", 8000), 18: ("G729", 8000)}
COMPACT = {"i": "call-id", "f": "from", "t": "to", "v": "via", "m": "contact",
           "c": "content-type", "l": "content-length"}
HINTS = {  # likely cause of a final failure response
    403: "wrong credentials, IP not allowed (ACL or trunk auth) or a calling rule",
    404: "the dial plan, routing or number format",
    408: "the next hop never answered (down, firewall, DNS), or it rang too long without an answer",
    480: "the endpoint is offline or not registered, or it rang too long without an answer",
    481: "the far end lost the dialog (often a session timer or NAT problem)",
    484: "the number format or dial plan",
    486: "the callee is busy",
    488: "no common codec, or SRTP offered on one side only",
    500: "an error on the far-end server",
    503: "no route or trunk available, or the server is overloaded",
    603: "the callee declined",
}
LOSS_PCT, JITTER_MS, GAP_S, MIN_STREAM, DUP_S = 1.0, 30.0, 2.0, 10, 0.05
SIP_START = re.compile(rb"^(?:[A-Z]+ \S+ SIP/2\.0\r?\n|SIP/2\.0 \d{3} )")
SIP_PORTS = (5060, 5061)
TIMER_B_S = 32  # RFC 3261 Timer B (64 x T1): an INVITE with no response at all for this long has failed


# ---------- capture files
def read_packets(path):
    """Yield (time, linktype, frame) for every packet in a pcap or pcapng file."""
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 24:
        raise ValueError("file is too short to be a capture")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        return _pcap(data)
    if magic == b"\x0a\x0d\x0d\x0a":
        return _pcapng(data)
    raise ValueError("not a pcap or pcapng file")


def _pcap(data):
    magic = data[:4]
    end = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    div = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
    linktype = struct.unpack(end + "I", data[20:24])[0] & 0x0FFFFFFF
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack(end + "IIII", data[off:off + 16])
        off += 16
        if off + incl > len(data):
            raise ValueError("capture is truncated")
        yield sec + frac / div, linktype, data[off:off + incl]
        off += incl
    if off != len(data):
        raise ValueError("capture is truncated")


def _pcapng(data):
    end, off, ifaces = "<", 0, []
    while off + 12 <= len(data):
        if data[off:off + 4] == b"\x0a\x0d\x0d\x0a":  # section header: byte order
            end = "<" if data[off + 8:off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            ifaces = []
        btype, blen = struct.unpack(end + "II", data[off:off + 8])
        if blen < 12 or off + blen > len(data):
            raise ValueError("capture is truncated or damaged")
        body = data[off + 8:off + blen - 4]
        if btype == 1:  # interface description
            div, opt = 1e6, 8
            while opt + 4 <= len(body):
                code, ln = struct.unpack(end + "HH", body[opt:opt + 4])
                if code == 0:
                    break
                if opt + 4 + ln > len(body):
                    raise ValueError("capture is damaged: interface option runs past its block")
                if code == 9 and ln:  # if_tsresol
                    v = body[opt + 4]
                    div = float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
                opt += 4 + ((ln + 3) & ~3)
            ifaces.append((struct.unpack(end + "H", body[:2])[0], div))
        elif btype == 6 and len(body) >= 20:  # enhanced packet
            iid, hi, lo, cap = struct.unpack(end + "IIII", body[:16])
            if iid < len(ifaces):
                yield ((hi << 32) | lo) / ifaces[iid][1], ifaces[iid][0], body[20:20 + cap]
        off += blen
    if off != len(data):
        raise ValueError("capture is truncated or damaged")


def ip_packet(linktype, fr):
    """Strip the link-layer header; return the IP packet or None."""
    if linktype == 1:  # Ethernet, with optional VLAN tags
        off = 12
        while fr[off:off + 2] in (b"\x81\x00", b"\x88\xa8"):
            off += 4
        return fr[off + 2:] if fr[off:off + 2] in (b"\x08\x00", b"\x86\xdd") else None
    if linktype == 113:  # Linux cooked v1 (tcpdump -i any)
        return fr[16:] if fr[14:16] in (b"\x08\x00", b"\x86\xdd") else None
    if linktype == 276:  # Linux cooked v2
        return fr[20:] if fr[0:2] in (b"\x08\x00", b"\x86\xdd") else None
    if linktype in (0, 108):  # BSD loopback
        return fr[4:]
    if linktype in (12, 14, 101, 228, 229):  # raw IP
        return fr
    return None


def dup_key(pkt):
    """The IP packet with its IPv4 header checksum and UDP checksum zeroed. With checksum
    offload, tcpdump -i any on loopback sees the outgoing copy before the checksum is filled
    in and the incoming copy after, so the two copies differ only there. Link-layer padding
    after the IP packet (short Ethernet frames) is cut off first."""
    b = bytearray(pkt)
    ver = b[0] >> 4 if b else 0
    if ver == 4 and len(b) >= 20:
        total = int.from_bytes(b[2:4], "big")
        if 20 <= total < len(b):
            del b[total:]
        b[10:12] = b"\0\0"
        ihl = (b[0] & 15) * 4
        if b[9] == 17 and len(b) >= ihl + 8:
            b[ihl + 6:ihl + 8] = b"\0\0"
    elif ver == 6 and len(b) >= 40:
        total = 40 + int.from_bytes(b[4:6], "big")
        if 40 < total < len(b):
            del b[total:]
        if b[6] == 17 and len(b) >= 48:
            b[46:48] = b"\0\0"
    return bytes(b)


def is_sip_tcp(pkt):
    """True for an IPv4 TCP packet on a SIP port (not decoded here)."""
    if not pkt or pkt[0] >> 4 != 4 or len(pkt) < 20 or pkt[9] != 6:
        return False
    seg = pkt[(pkt[0] & 15) * 4:]
    if len(seg) < 4:
        return False
    sport, dport = struct.unpack(">HH", seg[:4])
    return sport in SIP_PORTS or dport in SIP_PORTS


def udp_of(pkt):
    """Return (src, sport, dst, dport, dscp, payload), 'frag' for a fragment, or None."""
    if not pkt:
        return None
    ver = pkt[0] >> 4
    if ver == 4 and len(pkt) >= 20:
        if pkt[9] != 17:
            return None
        if struct.unpack(">H", pkt[6:8])[0] & 0x3FFF:  # more-fragments flag or an offset
            return "frag"
        ihl, total = (pkt[0] & 15) * 4, struct.unpack(">H", pkt[2:4])[0]
        src, dst, dscp = pkt[12:16], pkt[16:20], pkt[1] >> 2
        seg = pkt[ihl:total] if total > ihl else pkt[ihl:]
    elif ver == 6 and len(pkt) >= 40:
        if pkt[6] != 17:  # extension headers are not followed
            return None
        src, dst, dscp, seg = pkt[8:24], pkt[24:40], ((pkt[0] & 15) << 2) | (pkt[1] >> 6), pkt[40:]
    else:
        return None
    if len(seg) < 8:
        return None
    sport, dport, ln = struct.unpack(">HHH", seg[:6])
    payload = seg[8:ln] if ln >= 8 else seg[8:]
    return str(ipaddress.ip_address(src)), sport, str(ipaddress.ip_address(dst)), dport, dscp, payload


# ---------- SIP and SDP
def parse_sip(payload):
    if not SIP_START.match(payload):
        return None
    parts = re.split(rb"\r?\n\r?\n", payload, maxsplit=1)
    lines = parts[0].decode("utf-8", "replace").splitlines()
    hdr = {}
    for ln in lines[1:]:
        key, sep, val = ln.partition(":")
        if sep:
            key = key.strip().lower()
            hdr.setdefault(COMPACT.get(key, key), val.strip())
    cseq = hdr.get("cseq", "").split()
    tag = re.search(r";\s*tag=([^;\s]+)", hdr.get("from", ""))
    msg = {"call_id": hdr.get("call-id", "?"), "cseq_method": cseq[-1].upper() if cseq else "",
           "cseq_num": int(cseq[0]) if cseq and cseq[0].isdigit() else None,
           "from_tag": tag.group(1) if tag else None,
           "from": _uri(hdr.get("from", "")), "to": _uri(hdr.get("to", "")), "sdp": None}
    if lines[0].startswith("SIP/2.0"):
        msg["code"] = int(lines[0][8:11])
        msg["label"] = lines[0][8:].strip()
        msg["method"] = None
    else:
        msg["method"] = lines[0].split()[0]
        msg["code"] = None
        msg["label"] = msg["method"]
    if len(parts) > 1 and "application/sdp" in hdr.get("content-type", "").lower():
        msg["sdp"] = parse_sdp(parts[1])
    return msg


def _uri(value):
    m = re.search(r"<([^>]+)>", value)
    return (m.group(1) if m else value.split(";")[0]).strip()


def parse_sdp(body):
    sess_ip, sess_dir, audio = None, "sendrecv", None
    for ln in body.decode("utf-8", "replace").splitlines():
        ln = ln.strip()
        if ln.startswith("m="):
            if audio is not None:  # only the first audio stream is used
                break
            p = ln[2:].split()
            if len(p) >= 3 and p[0] == "audio":
                audio = {"ip": None, "port": int(p[1]), "proto": p[2], "pts": p[3:], "rtpmap": {},
                         "dir": sess_dir}
            continue
        if ln.startswith("c="):
            ip = ln.split()[-1].split("/")[0]
            if audio:
                audio["ip"] = ip
            else:
                sess_ip = ip
        elif ln[2:] in ("sendrecv", "sendonly", "recvonly", "inactive") and ln.startswith("a="):
            if audio:
                audio["dir"] = ln[2:]
            else:
                sess_dir = ln[2:]
        elif audio and ln.startswith("a=rtpmap:"):
            pt, _, enc = ln[9:].partition(" ")
            audio["rtpmap"][pt] = enc
    if audio:
        audio["ip"] = audio["ip"] or sess_ip
    return audio


PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                  "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def is_private(ip):
    """RFC 1918, carrier-grade NAT, link-local and IPv6 ULA addresses: not reachable across NAT."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in PRIVATE_NETS)


def codec_name(pt, sdp):
    enc = (sdp or {}).get("rtpmap", {}).get(str(pt))
    if enc:
        name, _, rate = enc.partition("/")
        return name, int(rate.split("/")[0]) if rate.split("/")[0].isdigit() else 8000
    return STATIC_PT.get(pt, ("PT%d" % pt, 8000))


# ---------- analysis
def analyse(path):
    msgs, rtp, frags, total, first_t, last_t = [], defaultdict(list), 0, 0, None, None
    tcp_sip = 0
    recent, order, dups = {}, deque(), 0
    for t, lt, fr in read_packets(path):
        total += 1
        first_t = t if first_t is None else first_t
        last_t = t
        ipk = ip_packet(lt, fr)
        if ipk:  # the same IP packet seen twice within DUP_S (tcpdump -i any on loopback, bridges)
            while order and t - order[0][0] > DUP_S:
                old_t, old_h = order.popleft()
                if recent.get(old_h) == old_t:
                    del recent[old_h]
            h = hash(dup_key(ipk))
            if h in recent:
                dups += 1
                continue
            recent[h] = t
            order.append((t, h))
        u = udp_of(ipk)
        if u == "frag":
            frags += 1
            continue
        if not u:
            tcp_sip += is_sip_tcp(ipk)
            continue
        src, sport, dst, dport, dscp, pl = u
        sip = parse_sip(pl)
        if sip:
            sip.update(t=t, src=src, sport=sport, dst=dst, dport=dport)
            msgs.append(sip)
        elif len(pl) >= 12 and pl[0] >> 6 == 2 and not 72 <= (pl[1] & 0x7F) <= 76:
            seq, ts, ssrc = struct.unpack(">HII", pl[2:12])
            rtp[(src, sport, dst, dport, ssrc)].append((t, seq, ts, pl[1] & 0x7F, dscp))
    calls, regs = build_calls(msgs)
    endpoints = {(c["sdp"][s]["ip"], c["sdp"][s]["port"]) for c in calls
                 for s in ("caller", "callee") if c["sdp"].get(s)}
    streams = []
    for key, pkts in rtp.items():
        if (key[2], key[3]) in endpoints or (key[0], key[1]) in endpoints or len(pkts) >= MIN_STREAM:
            streams.append(stream_stats(key, pkts))
    result = {"file": path, "packets": total, "start": first_t, "end": last_t,
              "fragments": frags, "duplicates": dups, "calls": calls, "registrations": regs, "streams": streams,
              "sip_messages": len(msgs), "tcp_sip": tcp_sip}
    attach_media(result)
    return result


def build_calls(msgs):
    calls, regs = {}, {}
    for m in msgs:
        if m["cseq_method"] == "REGISTER":
            r = regs.setdefault(m["call_id"], {"aor": m["to"], "requests": 0, "last": None})
            if m["method"] == "REGISTER":
                r["requests"] += 1
            elif m["code"] and m["code"] >= 200:
                r["last"] = m["label"]
            continue
        if m["method"] == "INVITE" and m["call_id"] not in calls:
            calls[m["call_id"]] = {"call_id": m["call_id"], "from": m["from"], "to": m["to"],
                                   "caller_ip": m["src"], "callee_ip": m["dst"], "ladder": [],
                                   "sdp": {}, "sdp_sig": {}, "final": None, "answered_at": None,
                                   "ended": None, "cancelled": False, "ok_hops": Counter(),
                                   "acked": False, "invites": 0, "replies": 0, "midcall": [],
                                   "caller_tag": m["from_tag"], "answer_cseq": None,
                                   "caller_addr": (m["src"], m["sport"]),
                                   "callee_addr": (m["dst"], m["dport"])}
        c = calls.get(m["call_id"])
        if not c:
            continue
        addr = (m["src"], m["sport"])
        if c["caller_tag"] and m["from_tag"]:  # requests carry the sender's tag in From
            by_caller = m["from_tag"] == c["caller_tag"]
            side = "caller" if by_caller == bool(m["method"]) else "callee"
        else:
            side = ("caller" if addr == c["caller_addr"] else "callee" if addr == c["callee_addr"]
                    else "caller" if m["src"] == c["caller_ip"] else "callee")
        note = ""
        if m["sdp"]:
            s = m["sdp"]
            c["sdp"][side], c["sdp_sig"][side] = s, m["src"]
            note = " (SDP %s:%s %s%s)" % (s["ip"], s["port"], s["proto"],
                                          "" if s["dir"] == "sendrecv" else " " + s["dir"])
        c["ladder"].append({"t": m["t"], "src": "%s:%d" % (m["src"], m["sport"]),
                            "dst": "%s:%d" % (m["dst"], m["dport"]), "msg": m["label"] + note})
        if m["method"] == "INVITE" and c["answered_at"] is None:
            c["invites"] += 1
        elif m["method"] == "CANCEL":
            c["cancelled"] = True
        elif m["method"] == "ACK" and c["answered_at"] is not None:
            c["acked"] = True
        elif m["method"] == "BYE" and not c["ended"]:
            c["ended"] = {"by": side, "ip": m["src"], "t": m["t"]}
        elif m["code"] and m["cseq_method"] == "INVITE":
            setup = c["answered_at"] is None or (m["cseq_num"] == c["answer_cseq"]
                                                 and m["from_tag"] in (None, c["caller_tag"]))
            if setup:  # replies to the INVITE that set up the call (any fork, any hop)
                c["replies"] += 1
                if c["answered_at"] is None and m["code"] >= 200:
                    if 200 <= m["code"] < 300:
                        c["answered_at"], c["final"] = m["t"], m["label"]
                        c["answer_cseq"] = m["cseq_num"]
                    elif m["code"] not in (401, 407):
                        c["final"] = m["label"]
                if 200 <= m["code"] < 300:
                    c["ok_hops"][(m["src"], m["dst"])] += 1
            elif m["code"] in (408, 481):
                c["midcall"].append(("problem", "re-INVITE got %s: the dialog was lost on one side "
                                     "(session timer or NAT binding problem)." % m["label"]))
            elif m["code"] >= 300 and m["code"] not in (401, 407, 487, 491):
                c["midcall"].append(("note", "re-INVITE rejected with %s: a hold, transfer or codec "
                                     "change failed; the call itself stays up." % m["label"]))
        elif m["code"] in (408, 481) and m["cseq_method"] == "BYE":
            c["midcall"].append(("note", "%s to BYE: the other side had already ended the call (both "
                                 "hung up at once) or had lost the dialog." % m["label"]))
        elif m["code"] in (408, 481) and m["cseq_method"] in ("UPDATE", "OPTIONS"):
            c["midcall"].append(("problem", "%s to %s: the dialog was lost on one side (session timer "
                                 "or NAT binding problem)." % (m["label"], m["cseq_method"])))
    for c in calls.values():  # retransmitted 2xx, per hop (a proxy capture sees each hop once)
        c["ok_count"] = max(c.pop("ok_hops").values(), default=0)
    return list(calls.values()), list(regs.values())


def stream_stats(key, pkts):
    src, sport, dst, dport, ssrc = key
    pts = Counter(p[3] for p in pkts)
    main_pt = pts.most_common(1)[0][0]
    ext, top = [], None
    for p in pkts:  # extend 16-bit sequence numbers relative to the highest seen (RFC 3550 A.1)
        if top is None:
            e = p[1] + 65536
        else:
            d = (p[1] - top) & 0xFFFF
            e = top + (d - 65536 if d >= 32768 else d)
        top = e if top is None or e > top else top
        ext.append(e)
    seen = set(ext)
    expected = max(ext) - min(ext) + 1
    lost = max(expected - len(seen), 0)
    gaps = [b[0] - a[0] for a, b in zip(pkts, pkts[1:])]
    return {"src": "%s:%d" % (src, sport), "dst": "%s:%d" % (dst, dport), "src_ip": src,
            "sport": sport, "dst_ip": dst, "dport": dport, "ssrc": "0x%08x" % ssrc,
            "packets": len(pkts), "pt": main_pt, "pt_all": sorted(pts),
            "dscp": Counter(p[4] for p in pkts).most_common(1)[0][0],
            "loss_pct": round(100.0 * lost / expected, 2) if expected else 0.0,
            "max_gap_s": round(max(gaps), 3) if gaps else 0.0,
            "duration_s": round(pkts[-1][0] - pkts[0][0], 3),
            "first_t": pkts[0][0], "last_t": pkts[-1][0], "_pkts": pkts}


def jitter_ms(pkts, pt, rate):
    j, prev = 0.0, None
    for t, _, ts, p, _ in pkts:
        if p != pt:
            continue
        if prev:
            dts = (ts - prev[1]) & 0xFFFFFFFF
            dts = dts - 0x100000000 if dts > 0x7FFFFFFF else dts
            d = (t - prev[0]) * rate - dts
            j += (abs(d) - j) / 16.0
        prev = (t, ts)
    return round(j / rate * 1000.0, 2)


def attach_media(res):
    used = set()
    sdp_endpoints = {(x["ip"], x["port"]) for c in res["calls"] for x in c["sdp"].values()}
    for c in res["calls"]:
        c["streams"], c["findings"] = [], []
        f = c["findings"]
        add = lambda sev, text: f.append({"severity": sev, "text": text})
        if c["sdp"].get("caller") and c["sdp"].get("callee"):
            a, b = c["sdp"]["caller"]["proto"], c["sdp"]["callee"]["proto"]
            if ("SAVP" in a.upper()) != ("SAVP" in b.upper()):
                add("problem", "Media profile mismatch: caller offers %s, callee answers %s "
                    "(SRTP on one side only)." % (a, b))
        if c["final"] is None and not c["cancelled"]:
            waited = (res["end"] or 0) - c["ladder"][0]["t"]
            if not c["replies"] and (c["invites"] > 1 or waited >= TIMER_B_S):
                what = ("INVITE sent %d times with no reply" % c["invites"] if c["invites"] > 1
                        else "INVITE got no reply in %.0f s (RFC 3261 Timer B is %d s)" % (waited, TIMER_B_S))
                add("problem", what + ": it is not reaching the far end or the reply is blocked "
                    "(firewall, wrong IP/port, DNS, routing).")
            else:
                add("note", "No final response in the capture (call still setting up, or the "
                    "capture is incomplete).")
        elif c["answered_at"] is None and c["final"]:
            code = int(c["final"][:3])
            if not (code == 487 and c["cancelled"]):
                hint = HINTS.get(code)
                add("problem", "Call failed: %s.%s" % (c["final"], " Likely cause: %s." % hint if hint else ""))
        if c["answered_at"] is not None and c["ok_count"] > 1 and not c["acked"]:
            add("problem", "200 OK sent %d times and no ACK seen: the ACK is not getting back "
                "(NAT, Contact or Record-Route problem). The call drops after about 32 s."
                % c["ok_count"])
        for sev, text in c["midcall"]:
            add(sev, text)
        reached = (check_media(c, res["streams"], used, add, res["end"], sdp_endpoints)
                   if c["answered_at"] is not None else set())
        for side in ("caller", "callee"):
            s, sig = c["sdp"].get(side), c["sdp_sig"].get(side)
            if not (s and is_private(s["ip"]) and not is_private(sig)):
                continue
            if side in reached:
                add("note", "The %s is behind NAT (SDP offers private %s:%s, SIP came from public %s), "
                    "but audio still reaches it: the far end sends RTP back to where the %s's RTP "
                    "comes from (symmetric RTP / latching)." % (side, s["ip"], s["port"], sig, side))
            else:
                add("problem" if c["answered_at"] is not None else "note",
                    "The %s's SDP offers private media address %s:%s, but its SIP came from public %s. "
                    "The far end will send audio to an address it cannot reach: a NAT problem "
                    "(expect one-way or no audio). Fix NAT handling (external IP setting, SBC, STUN, "
                    "or symmetric RTP on the far end) and check for a SIP ALG."
                    % (side, s["ip"], s["port"], sig))
        if c["ended"]:
            c["result"] = "ended by %s (BYE from %s)" % (c["ended"]["by"], c["ended"]["ip"])
            if c["answered_at"] is not None:
                c["result"] = "answered, %s after %.1f s" % (c["result"], c["ended"]["t"] - c["answered_at"])
        else:
            c["result"] = ("answered, still up at end of capture" if c["answered_at"] is not None
                           else (c["final"] or "no final response"))
    res["other_streams"] = [s for s in res["streams"] if id(s) not in used]
    for s in res["streams"]:
        if "codec" not in s:
            name, rate = codec_name(s["pt"], None)
            s["codec"], s["jitter_ms"] = name, jitter_ms(s["_pkts"], s["pt"], rate)
        s.pop("_pkts")


MEDIA_SLACK_S = 5  # RTP may start just before the answer and end just after the BYE


def check_media(c, streams, used, add, cap_end=None, sdp_endpoints=None):
    # A phone that reuses one RTP port for every call makes address-only matching
    # count a later call's audio as this call's. Only streams overlapping this
    # call's media time count.
    start = (c["answered_at"] if c["answered_at"] is not None else 0) - MEDIA_SLACK_S
    end = (c["ended"]["t"] if c["ended"] else (cap_end if cap_end is not None else float("inf"))) + MEDIA_SLACK_S

    def in_call(s):
        return s["last_t"] >= start and s["first_t"] <= end
    sides = {}
    for side in ("caller", "callee"):
        s = c["sdp"].get(side)
        if s:
            sig = c["sdp_sig"][side]
            # Behind NAT, RTP to the private SDP address never arrives: only the public side counts.
            ips = {sig} if is_private(s["ip"]) and not is_private(sig) else {s["ip"], sig}
            sides[side] = (ips, s["port"], s)
    toward = {side: [s for s in streams if in_call(s) and s["dst_ip"] in ips and s["dport"] == port]
              for side, (ips, port, _) in sides.items()}
    for side, other in (("caller", "callee"), ("callee", "caller")):
        if side in sides and other in sides:  # latching: RTP sent back to where side's RTP comes from
            back = {(s["src_ip"], s["sport"]) for s in toward[other]}
            have = {id(s) for s in toward[side]}
            toward[side] += [s for s in streams if in_call(s) and (s["dst_ip"], s["dport"]) in back
                             and id(s) not in have]
    for side, (ips, port, sdp) in sides.items():
        for s in toward[side]:
            used.add(id(s))
            c["streams"].append(s)
            name, rate = codec_name(s["pt"], sdp)
            s["codec"], s["jitter_ms"] = name, jitter_ms(s["_pkts"], s["pt"], rate)
            evt = {pt for pt, enc in sdp["rtpmap"].items() if enc.lower().startswith("telephone-event")}
            if str(s["pt"]) not in sdp["pts"] and str(s["pt"]) not in evt:
                add("problem", "RTP to %s uses payload type %d, which its SDP did not list (%s): "
                    "codec mismatch." % (s["dst"], s["pt"], " ".join(sdp["pts"])))
    reached = {side for side in sides if toward[side]}
    if len(sides) < 2:
        add("note", "Only one side's SDP was seen, so the media path cannot be checked.")
        return reached
    held = any(sides[x][2]["dir"] != "sendrecv" for x in sides)
    if not toward["caller"] and not toward["callee"]:
        add("problem", "Answered, but no RTP to either side's SDP address in the capture. Either "
            "the capture did not include RTP (capture filter, wrong interface) or no audio flowed "
            "(firewall blocking RTP ports, wrong SDP address).")
    elif not held:
        for side, other in (("caller", "callee"), ("callee", "caller")):
            if toward[side]:
                continue
            addr = "%s:%s" % (c["sdp"][side]["ip"], c["sdp"][side]["port"])
            # RTP from the other side's address, not counting what goes to it: on one host
            # (loopback, or caller and callee on the same box) both sides share the address.
            to_other = {id(s) for s in toward[other]}
            if not any(in_call(s) and s["src_ip"] in sides[other][0] and id(s) not in to_other
                       for s in streams):
                # Streams no call has claimed and no call's SDP names, in this call's time:
                # media may leave from another address. Other calls' audio is not listed.
                eps = sdp_endpoints or set()
                loose = ["%s -> %s" % (s["src"], s["dst"]) for s in streams
                         if id(s) not in used and in_call(s)
                         and (s["src_ip"], s["sport"]) not in eps and (s["dst_ip"], s["dport"]) not in eps]
                extra = (" RTP not matched to this call: %s%s." % (
                    ", ".join(loose[:3]), " and %d more" % (len(loose) - 3) if len(loose) > 3 else "")
                    if loose else "")
                add("problem", "One-way audio: the %s sent no RTP from its SDP or SIP address (%s) "
                    "in this capture, so the %s hears silence. Either its audio is blocked before "
                    "the capture point, it leaves from another address (such as a separate media "
                    "server), or it is not sending (muted, or a system that only listens, such as "
                    "an IVR waiting for digits; then this is expected).%s"
                    % (other, ", ".join(sorted(sides[other][0])), side, extra))
            else:
                add("problem", "One-way audio: RTP reaches the %s but none goes to the %s's "
                    "address %s. Check NAT/SDP addresses, firewall rules for that direction, "
                    "and where the SBC/PBX anchors media." % (other, side, addr))
    for s in c["streams"]:
        if s["loss_pct"] >= LOSS_PCT:
            add("problem", "Packet loss %.1f%% on %s -> %s (1-2%% is already audible)."
                % (s["loss_pct"], s["src"], s["dst"]))
        if s["jitter_ms"] >= JITTER_MS:
            add("problem", "High jitter %.1f ms on %s -> %s (choppy audio)."
                % (s["jitter_ms"], s["src"], s["dst"]))
        if s["max_gap_s"] >= GAP_S:
            add("note", "%.1f s gap in RTP on %s -> %s (silence suppression, hold, or the path "
                "dropped)." % (s["max_gap_s"], s["src"], s["dst"]))
        if s["dscp"] != 46:
            add("note", "RTP %s -> %s is marked DSCP %d, not EF (46): no voice priority on "
                "congested links." % (s["src"], s["dst"], s["dscp"]))
    return reached


# ---------- output
def stamp(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%H:%M:%S.%f")[:-3]


def print_report(res, brief):
    span = (res["end"] - res["start"]) if res["start"] is not None else 0
    print("Capture: %s, %d packets over %.1f s" % (res["file"], res["packets"], span))
    print("Found: %d call(s), %d registration(s), %d RTP stream(s)"
          % (len(res["calls"]), len(res["registrations"]), len(res["streams"])))
    if res["duplicates"]:
        print("Note: %d duplicate packet(s) dropped (the same packet captured twice, e.g. tcpdump -i any "
              "on loopback)." % res["duplicates"])
    if res["fragments"]:
        print("Note: %d fragmented UDP packet(s) skipped. Large SIP messages over UDP get "
              "fragmented and are often dropped by firewalls; consider SIP over TCP." % res["fragments"])
    for r in res["registrations"]:
        print("Registration %s: %d REGISTER, last final response: %s"
              % (r["aor"], r["requests"], r["last"] or "none"))
    for n, c in enumerate(res["calls"], 1):
        print("\nCall %d: %s -> %s\n  Call-ID: %s" % (n, c["from"], c["to"], c["call_id"]))
        if not brief:
            for l in c["ladder"]:
                print("  %s  %s -> %s  %s" % (stamp(l["t"]), l["src"], l["dst"], l["msg"]))
        print("  Result: %s" % c["result"])
        for s in c["streams"]:
            print("  RTP %s -> %s  %s  %d pkts  loss %.1f%%  jitter %.1f ms  DSCP %d"
                  % (s["src"], s["dst"], s["codec"], s["packets"], s["loss_pct"], s["jitter_ms"], s["dscp"]))
        for f in c["findings"]:
            print("  %s %s" % ("PROBLEM:" if f["severity"] == "problem" else "note:", f["text"]))
    if res["other_streams"]:
        print("\nRTP not matched to a call in this capture:")
        for s in res["other_streams"]:
            print("  %s -> %s  %s  %d pkts  loss %.1f%%  jitter %.1f ms"
                  % (s["src"], s["dst"], s["codec"], s["packets"], s["loss_pct"], s["jitter_ms"]))
    problems = sum(f["severity"] == "problem" for c in res["calls"] for f in c["findings"])
    print("\nSummary: %d problem(s) found" % problems)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Summarise SIP calls and RTP in a pcap/pcapng and flag VoIP faults.")
    ap.add_argument("capture", help="pcap or pcapng file")
    ap.add_argument("--brief", action="store_true", help="skip the per-message SIP ladder")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = ap.parse_args(argv)
    try:
        res = analyse(args.capture)
    except (OSError, ValueError, struct.error) as e:
        print("Could not read %s: %s" % (args.capture, e), file=sys.stderr)
        return 3
    if args.json:
        for c in res["calls"]:
            for k in ("sdp_sig", "caller_addr", "callee_addr"):
                c.pop(k, None)
        print(json.dumps(res, indent=2, default=str))
    else:
        print_report(res, args.brief)
    if any(f["severity"] == "problem" for c in res["calls"] for f in c["findings"]):
        return 1
    why = []
    if not res["sip_messages"]:
        why.append("no SIP over UDP was decoded")
    if res["fragments"]:
        why.append("%d fragmented UDP packet(s) were skipped" % res["fragments"])
    if res["tcp_sip"]:
        why.append("%d SIP-over-TCP packet(s) were not decoded" % res["tcp_sip"])
    if why:
        print("sip_pcap_check: not fully checked (%s); this is not a clean result" % "; ".join(why),
              file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
