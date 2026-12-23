"""Read a capture offline: DSCP, VLAN tags, SIP and RTP packets.

Standard library only. Reads classic pcap (micro- or nanosecond) and pcapng (Wireshark's
default, with one or more interfaces). Link types: Ethernet, raw IP, Linux cooked v1 (113)
and Linux cooked v2 (276, written by tcpdump -i any).
RTP is recognised by its header shape (version 2, not RTCP), then confirmed per stream:
a DNS or other packet that only looks like RTP is not counted as audio.
"""
import os
import re
import socket
import struct

LINKTYPES = {1: "ethernet", 101: "raw-ip", 113: "linux-sll", 276: "linux-sll2"}
DSCP_NAMES = {0: "BE", 8: "CS1", 10: "AF11", 18: "AF21", 24: "CS3", 26: "AF31",
              34: "AF41", 40: "CS5", 46: "EF", 48: "CS6"}
SIP_START = re.compile(rb"^(SIP/2\.0 \d{3} |(INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|INFO|UPDATE|"
                       rb"PRACK|SUBSCRIBE|NOTIFY|REFER|MESSAGE|PUBLISH) \S+ SIP/2\.0\r?\n)")
CALL_ID = re.compile(rb"(?im)^(?:Call-ID|i):[ \t]*([^\r\n]+)")
RTCP_TYPES = range(72, 77)
MIN_STREAM = 10      # RTP packets in one SSRC and port pair before it is believed to be audio
SHB = b"\x0a\x0d\x0d\x0a"


class CaptureError(Exception):
    """The file cannot be read; reported as 'could not be checked'."""


def _pcap_records(data):
    """Classic pcap. Returns (records, truncated). record: (linktype, ts, frame, orig_len)."""
    if len(data) < 24:
        raise CaptureError("file is too short to be a capture")
    magics = {b"\xa1\xb2\xc3\xd4": (">", 1e6), b"\xd4\xc3\xb2\xa1": ("<", 1e6),
              b"\xa1\xb2\x3c\x4d": (">", 1e9), b"\x4d\x3c\xb2\xa1": ("<", 1e9)}
    if data[:4] not in magics:
        raise CaptureError("not a libpcap or pcapng file")
    endian, scale = magics[data[:4]]
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    recs, pos = [], 24
    while pos + 16 <= len(data):
        sec, frac, incl, orig = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        if pos + incl > len(data):
            return recs, True
        recs.append((linktype, sec + frac / scale, data[pos:pos + incl], orig))
        pos += incl
    return recs, pos < len(data)


def _pcapng_records(data):
    """pcapng, every section. Returns (records, truncated). Each interface keeps its link type."""
    recs, pos, endian, ifaces = [], 0, "<", []
    while pos + 12 <= len(data):
        if data[pos:pos + 4] == SHB:
            bom = data[pos + 8:pos + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise CaptureError("damaged pcapng section header")
            ifaces = []
        blen = struct.unpack(endian + "I", data[pos + 4:pos + 8])[0]
        if blen < 12 or blen % 4:
            raise CaptureError("damaged pcapng block")
        if pos + blen > len(data):
            return recs, True
        btype = struct.unpack(endian + "I", data[pos:pos + 4])[0]
        body = data[pos + 8:pos + blen - 4]
        if btype == 1 and len(body) >= 8:                       # interface description
            linktype = struct.unpack(endian + "H", body[:2])[0]
            scale, i = 1e6, 8
            while i + 4 <= len(body):
                code, olen = struct.unpack(endian + "HH", body[i:i + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:                     # if_tsresol
                    v = body[i + 4]
                    scale = float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
                i += 4 + ((olen + 3) & ~3)
            ifaces.append((linktype, scale))
        elif btype == 6 and len(body) >= 20:                    # enhanced packet
            iface, hi, lo, caplen, orig = struct.unpack(endian + "IIIII", body[:20])
            if iface < len(ifaces):
                link, scale = ifaces[iface]
                recs.append((link, ((hi << 32) | lo) / scale, body[20:20 + caplen], orig))
        elif btype == 3 and len(body) >= 4 and ifaces:          # simple packet
            orig = struct.unpack(endian + "I", body[:4])[0]
            recs.append((ifaces[0][0], 0.0, body[4:], orig))
        pos += blen
    return recs, pos < len(data)


def _ipv4(ip):
    """Return (fields, reason). reason is set when the packet is skipped."""
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None, "ipv6" if ip[:1] and ip[0] >> 4 == 6 else "other"
    ihl = (ip[0] & 15) * 4
    if ihl < 20 or len(ip) < ihl:
        return None, "truncated"
    frag = struct.unpack("!H", ip[6:8])[0]
    if frag & 0x3FFF:
        return None, "fragment"
    total = struct.unpack("!H", ip[2:4])[0]
    return {"dscp": ip[1] >> 2, "proto": ip[9],
            "src": socket.inet_ntoa(ip[12:16]), "dst": socket.inet_ntoa(ip[16:20]),
            "body": ip[ihl:max(ihl, min(total, len(ip)) if total else len(ip))]}, None


def _layer3(frame, linktype):
    """Return (ip bytes, vlan id or None, reason or None)."""
    if linktype == 1:
        if len(frame) < 14:
            return None, None, "truncated"
        etype = struct.unpack("!H", frame[12:14])[0]
        off, vlan = 14, None
        while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:
            tci, etype = struct.unpack("!HH", frame[off:off + 4])
            if vlan is None:
                vlan = tci & 0x0FFF
            off += 4
        if etype == 0x86DD:
            return None, vlan, "ipv6"
        if etype != 0x0800:
            return None, vlan, "other"
        return frame[off:], vlan, None
    if linktype in (113, 276):
        # v1: protocol type at 14, 16-byte header. v2: protocol type at 0, 20-byte header.
        head, at = (16, 14) if linktype == 113 else (20, 0)
        if len(frame) < head:
            return None, None, "truncated"
        etype = struct.unpack("!H", frame[at:at + 2])[0]
        if etype == 0x86DD:
            return None, None, "ipv6"
        if etype != 0x0800:
            return None, None, "other"
        return frame[head:], None, None
    return frame, None, None


def decode(frame, linktype):
    """Return (packet dict or None, skip reason or None)."""
    ip_bytes, vlan, reason = _layer3(frame, linktype)
    if reason:
        return None, reason
    ip, reason = _ipv4(ip_bytes)
    if reason:
        return None, reason
    pkt = {"src": ip["src"], "dst": ip["dst"], "dscp": ip["dscp"], "vlan": vlan,
           "proto": {17: "udp", 6: "tcp"}.get(ip["proto"], "other"),
           "sport": None, "dport": None, "payload": b""}
    body = ip["body"]
    if pkt["proto"] == "udp" and len(body) >= 8:
        pkt["sport"], pkt["dport"] = struct.unpack("!HH", body[:4])
        pkt["payload"] = body[8:]
    elif pkt["proto"] == "tcp" and len(body) >= 4:
        pkt["sport"], pkt["dport"] = struct.unpack("!HH", body[:4])
    return pkt, None


def classify(pkt):
    """Return 'sip', 'rtp', 'sip-tcp' or 'other'."""
    if pkt["proto"] == "tcp":
        return "sip-tcp" if (pkt["dport"] in (5060, 5061) or pkt["sport"] in (5060, 5061)) else "other"
    p = pkt["payload"]
    if pkt["proto"] != "udp" or not p:
        return "other"
    if SIP_START.match(p):
        return "sip"
    if len(p) >= 12 and p[0] >> 6 == 2 and (p[1] & 0x7F) not in RTCP_TYPES:
        return "rtp"
    return "other"


def rtp_fields(payload):
    cc = payload[0] & 15
    seq, ts, ssrc = struct.unpack("!HII", payload[2:12])
    return {"pt": payload[1] & 0x7F, "marker": payload[1] >> 7, "seq": seq, "ts": ts,
            "ssrc": ssrc, "header_len": 12 + 4 * cc}


def _confirm_streams(packets):
    """Keep an RTP-shaped packet as audio only if it is part of a real stream: same addresses,
    ports and SSRC, at least MIN_STREAM packets, and sequence numbers that mostly step forward."""
    groups = {}
    for p in packets:
        if p["kind"] == "rtp":
            groups.setdefault((p["src"], p["sport"], p["dst"], p["dport"], p["ssrc"]), []).append(p)
    for pkts in groups.values():
        steps = sum(1 for a, b in zip(pkts, pkts[1:]) if 0 < (b["seq"] - a["seq"]) & 0xFFFF <= 100)
        ok = len(pkts) >= MIN_STREAM and steps >= 0.8 * (len(pkts) - 1)
        for p in pkts:
            if not ok:
                p["kind"] = "other"


def read_capture(path):
    """Read every packet. Returns (packets, info). Raises CaptureError."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise CaptureError("cannot open file: %s" % exc.strerror)
    if data[:4] == SHB:
        records, truncated = _pcapng_records(data)
    else:
        records, truncated = _pcap_records(data)
    if not records:
        raise CaptureError("no packets in the file")
    if not any(r[0] in LINKTYPES for r in records):
        raise CaptureError("link type %d is not read (use Ethernet, raw IP or Linux cooked)"
                           % records[0][0])
    info = {"file": os.path.basename(path), "frames": 0,
            "link": LINKTYPES.get(records[0][0], "other"),
            "skipped": {"ipv6": 0, "fragment": 0, "other": 0, "truncated": 1 if truncated else 0}}
    packets = []
    for linktype, ts, frame, orig in records:
        info["frames"] += 1
        if linktype not in LINKTYPES:
            info["skipped"]["other"] += 1
            continue
        pkt, reason = decode(frame, linktype)
        if reason:
            info["skipped"][reason] += 1
            continue
        pkt["ts"] = ts
        pkt["cut"] = len(frame) < orig          # the capture cut the packet short
        pkt["kind"] = classify(pkt)
        if pkt["kind"] == "rtp":
            f = rtp_fields(pkt["payload"])
            pkt["seq"], pkt["ssrc"] = f["seq"], f["ssrc"]
        packets.append(pkt)
    _confirm_streams(packets)
    return packets, info


def dscp_name(value):
    return "%s (%d)" % (DSCP_NAMES.get(value, "other"), value)


def sip_message(pkt):
    """Return (call_id, first line, text) for a SIP packet."""
    text = pkt["payload"].decode("utf-8", "replace")
    m = CALL_ID.search(pkt["payload"])
    call_id = m.group(1).decode("utf-8", "replace").strip() if m else ""
    return call_id, text.split("\n", 1)[0].strip(), text


def summarise(packets):
    """Group packets into the views the audit needs."""
    out = {"audio": {}, "signalling": {}, "rtp": {}, "sip": [], "vlans": {}, "rtp_count": 0}
    for p in packets:
        direction = "%s -> %s" % (p["src"], p["dst"])
        if p["vlan"] is not None:
            out["vlans"][p["vlan"]] = out["vlans"].get(p["vlan"], 0) + 1
        if p["kind"] == "rtp":
            out["rtp_count"] += 1
            d = out["audio"].setdefault(direction, {})
            d[p["dscp"]] = d.get(p["dscp"], 0) + 1
            out["rtp"].setdefault(p["ssrc"], []).append(
                {"t": p["ts"], "seq": p["seq"], "ts": rtp_fields(p["payload"])["ts"],
                 "marker": rtp_fields(p["payload"])["marker"], "pt": rtp_fields(p["payload"])["pt"],
                 "dscp": p["dscp"], "vlan": p["vlan"], "direction": direction})
        elif p["kind"] in ("sip", "sip-tcp"):
            d = out["signalling"].setdefault(direction, {})
            d[p["dscp"]] = d.get(p["dscp"], 0) + 1
            if p["kind"] == "sip":
                call_id, first, text = sip_message(p)
                out["sip"].append({"t": p["ts"], "call_id": call_id, "first": first,
                                   "dscp": p["dscp"], "direction": direction, "text": text,
                                   "cut": p["cut"]})
    return out
