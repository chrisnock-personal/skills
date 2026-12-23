"""Find SIP calls and their Identity headers in a capture, a SIP log or pasted text. No network."""
import bisect
import email.utils
import re
import struct
from urllib.parse import unquote

from es256 import CannotCheck

MAX_INPUT = 200 * 1024 * 1024
MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\xc3\xd4": (">", 1e6), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
START = re.compile(rb"(?:[A-Z]{3,12} \S+ SIP/2\.0|SIP/2\.0 \d{3}[^\r\n]*)\r?\n")
TEXT_START = re.compile(r"^([ \t]*)((?:[A-Z]{3,12} \S+ SIP/2\.0|SIP/2\.0 \d{3}.*))$")
TOKEN = re.compile(r"(?<![\w.-])eyJ[\w-]+\.[\w-]*\.[\w-]+(?:\s*;\s*(?:info\s*=\s*<[^>\s]*>|[\w-]+\s*=\s*\"?[\w.-]+\"?))*")
SHORT = {"i": "call-id", "f": "from", "t": "to", "l": "content-length", "y": "identity"}


# ---------- capture files ----------


def frames(data):
    """(time, link type, bytes, cut) for each packet of a pcap or pcapng file."""
    if data[:4] in MAGIC:
        end, div = MAGIC[data[:4]]
        link, pos = struct.unpack(end + "I", data[20:24])[0] & 0x0FFFFFFF, 24
        while pos + 16 <= len(data):
            sec, part, size, full = struct.unpack(end + "IIII", data[pos:pos + 16])
            yield sec + part / div, link, data[pos + 16:pos + 16 + size], size < full or pos + 16 + size > len(data)
            pos += 16 + size
        return
    end, pos, ports = "<", 0, []
    while pos + 12 <= len(data):
        if data[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":
            end, ports = "<" if data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">", []
        kind, size = struct.unpack(end + "II", data[pos:pos + 8])
        if size < 12:
            raise CannotCheck("the capture is damaged")
        body = data[pos + 8:pos + size - 4]
        if kind == 1:
            div, opt = 1e6, 8
            while opt + 4 <= len(body):
                code, length = struct.unpack(end + "HH", body[opt:opt + 4])
                if code == 0:
                    break
                if code == 9 and length and opt + 4 < len(body):
                    v = body[opt + 4]
                    div = float(2 ** (v & 127)) if v & 128 else float(10 ** v)
                opt += 4 + (length + 3 & ~3)
            ports.append((struct.unpack(end + "H", body[:2])[0], div))
        elif kind == 6 and len(body) >= 20:
            port, high, low, size_in, full = struct.unpack(end + "IIIII", body[:20])
            if port < len(ports):
                yield (high << 32 | low) / ports[port][1], ports[port][0], body[20:20 + size_in], size_in < full or pos + size > len(data)
        pos += size


def ip_of(link, frame):
    if link == 1:
        pos = 12
        while frame[pos:pos + 2] in (b"\x81\x00", b"\x88\xa8"):
            pos += 4
        return frame[pos + 2:] if frame[pos:pos + 2] in (b"\x08\x00", b"\x86\xdd") else b""
    if link == 113:
        return frame[16:] if frame[14:16] in (b"\x08\x00", b"\x86\xdd") else b""
    if link == 276:
        return frame[20:] if frame[:2] in (b"\x08\x00", b"\x86\xdd") else b""
    return frame[4:] if link in (0, 108) else frame if link in (12, 14, 101, 228, 229) else b""


class Packets:
    """Puts IP fragments and TCP streams back together."""

    def __init__(self):
        self.parts, self.streams, self.notes = {}, {}, []

    def note(self, text):
        if text not in self.notes:
            self.notes.append(text)

    def whole(self, ip):
        """(addresses, protocol, payload), or None until every fragment is there."""
        if len(ip) >= 20 and ip[0] >> 4 == 4:
            head, total = (ip[0] & 15) * 4, struct.unpack(">H", ip[2:4])[0]
            key, proto, flags = (ip[12:16], ip[16:20], ip[4:6], ip[9]), ip[9], struct.unpack(">H", ip[6:8])[0]
            body, more, offset = ip[head:total] if total > head else ip[head:], flags & 0x2000, (flags & 0x1FFF) * 8
        elif len(ip) >= 40 and ip[0] >> 4 == 6:
            proto, body, more, offset = ip[6], ip[40:40 + struct.unpack(">H", ip[4:6])[0]], 0, 0
            while proto in (0, 43, 60) and len(body) >= 8:
                proto, body = body[0], body[8 + body[1] * 8:]
            key = (ip[8:24], ip[24:40], b"", proto)
            if proto == 44 and len(body) >= 8:
                field = struct.unpack(">H", body[2:4])[0]
                proto, key, more, offset, body = body[0], key[:2] + (body[4:8], body[0]), field & 1, field & 0xFFF8, body[8:]
        else:
            return None
        if not more and not offset:
            return key[:2], proto, body
        have = self.parts.setdefault(key, {})
        have[offset] = body, bool(more)
        joined = b""
        while len(joined) in have:
            piece, more = have[len(joined)]
            joined += piece
            if not more:
                del self.parts[key]
                return key[:2], proto, joined
            if not piece:
                break
        return None

    def add_tcp(self, ends, when, segment):
        seq, head, flags = struct.unpack(">I", segment[4:8])[0], (segment[12] >> 4) * 4, segment[13]
        flow, body = ends + (segment[:4],), segment[head:]
        streams = self.streams.setdefault(flow, [])
        if flags & 2 or not streams:
            streams.append((seq + (1 if flags & 2 else 0), []))
        if body:
            streams[-1][1].append(((seq - streams[-1][0] + 2 ** 31) % 2 ** 32 - 2 ** 31, when, body))

    def tcp_messages(self):
        for flow in self.streams.values():
            for _, pieces in flow:
                pieces.sort(key=lambda piece: piece[:2])
                data, marks, pos = bytearray(), [], pieces[0][0] if pieces else 0
                for offset, when, body in pieces + [(None, 0, b"")]:
                    if offset is None or offset > pos:
                        yield from self.split(bytes(data), marks)
                        if offset is None:
                            break
                        self.note("Part of a TCP connection is missing from the capture.")
                        data, marks, pos = bytearray(), [], offset
                    new = body[pos - offset:]
                    if new:
                        marks.append((len(data), when))
                        data += new
                        pos += len(new)

    def split(self, data, marks):
        if data[:1] in (b"\x14", b"\x15", b"\x16", b"\x17") and data[1:2] == b"\x03":
            self.note("Some traffic is encrypted (TLS), so calls in it cannot be read. Use the SIP log of the phone system instead.")
            return
        pos, starts, blank = 0, [start for start, _ in marks], re.compile(rb"\r?\n\r?\n")
        while True:
            found = START.search(data, pos)
            if not found:
                return
            end = blank.search(data, found.start())
            if not end:
                self.note("A SIP message is cut short in the capture.")
            stop = end.end() if end else len(data)
            size = re.search(rb"(?im)^(?:content-length|l)[ \t]*:[ \t]*(\d{1,7})", data[found.start():stop])
            yield marks[bisect.bisect_right(starts, found.start()) - 1][1], data[found.start():stop]
            pos = stop + (int(size.group(1)) if size else 0)


def from_capture(data):
    packets, messages = Packets(), []
    for when, link, frame, cut in frames(data):
        try:
            got = packets.whole(ip_of(link, frame))
            if not got:
                continue
            ends, proto, body = got
            if proto == 17 and len(body) > 8:
                if START.match(body[8:]):
                    messages.append((when, body[8:]))
                    if cut:
                        packets.note("Packets are cut short in the capture. Record again with full packets (tcpdump -s 0).")
            elif proto == 6 and len(body) >= 20:
                packets.add_tcp(ends, when, body)
        except (IndexError, struct.error):
            packets.note("A damaged packet was skipped.")
    if packets.parts:
        packets.note("Some packets arrived in pieces and a piece is missing from the capture.")
    messages += packets.tcp_messages()
    messages.sort(key=lambda m: m[0])
    parsed = []
    for when, raw in messages:
        head, *body = re.split(rb"\r?\n\r?\n", raw, maxsplit=1)
        lines = re.split(r"\r?\n", head.decode("utf-8", "replace"))
        if not body:  # cut inside the headers: the last one may be only half there
            packets.note("A SIP message is cut short in the capture.")
            while len(lines) > 1 and lines.pop()[:1] in (" ", "\t"):
                pass
        parsed.append(dict(message(lines, when), cut=not body))
    return parsed, packets.notes


# ---------- text ----------


def from_text(text):
    lines, messages, pos = text.splitlines(), [], 0
    while pos < len(lines):
        found = TEXT_START.match(lines[pos].rstrip())
        pos += 1
        if found:
            block = [found.group(2)]
            while pos < len(lines) and lines[pos].strip() and not TEXT_START.match(lines[pos].rstrip()):
                line = lines[pos]
                block.append(line[len(found.group(1)):] if line.startswith(found.group(1)) else line)
                pos += 1
            messages.append(message(block, None))
    if messages:
        return messages, []
    loose = re.sub(r"\r?\n[ \t]+(?=\S)", " ", text)
    found = [m.group(0) for m in TOKEN.finditer(loose)]
    found += [m.group(1).strip() for m in re.finditer(r"(?im)^[ \t]*identity[ \t]*:(.*)$", loose) if not TOKEN.search(m.group(1))]
    if not found:
        return [], []
    return [{"kind": "TOKEN", "code": None, "time": None, "headers": {"identity": found}}], []


def message(lines, when):
    headers, last = {}, None
    for line in lines[1:]:
        if line[:1] in (" ", "\t") and last:
            headers[last][-1] += " " + line.strip()
            continue
        name, colon, value = line.partition(":")
        if colon:
            last = SHORT.get(name.strip().lower(), name.strip().lower())
            headers.setdefault(last, []).append(value.strip())
    words = lines[0].split(None, 2)
    code = int(words[1]) if words[0].startswith("SIP/") else None
    return {"kind": words[0], "code": code, "uri": words[1], "phrase": words[2] if code and len(words) > 2 else "", "time": when, "headers": headers}


def number_of(value):
    """The phone number or user in a SIP or tel address, or None."""
    found = re.search(r"(?i)\b(?:sips?|tel):([^@>;\s,]+)", value or "")
    return unquote(found.group(1)) if found else None


# ---------- calls ----------


def read_calls(raw):
    """(calls, notes). A call is the first INVITE of a dialog, with what came back for it."""
    if len(raw) > MAX_INPUT:
        raise CannotCheck("the input is larger than 200 MB. Cut the capture down to the call first")
    if raw[:4] in MAGIC or raw[:4] == b"\x0a\x0d\x0d\x0a":
        try:
            messages, notes = from_capture(raw)
        except struct.error:
            raise CannotCheck("the capture is damaged")
    else:
        messages, notes = from_text(raw.decode("utf-8", "replace"))
    calls, by_id = [], {}
    for item in messages:
        heads = item["headers"]
        first = lambda name: (heads.get(name) or [None])[0]  # noqa: E731
        call_id = first("call-id")
        if item["code"]:
            reasons = [part for part in ",".join(heads.get("reason", [])).split(",") if re.match(r"(?i)\s*(?:STIR|SIP)\s*;", part)]
            stir = next(filter(None, (re.search(r"(?i);\s*cause\s*=\s*(403|428|43[678])\b(.*)", part) for part in reasons)), None)
            for call in by_id.get(call_id, []) if (first("cseq") or "").upper().endswith("INVITE") else []:
                if item["code"] >= 300 or stir:
                    call["answers"].append((int(stir.group(1)), stir.group(2)) if stir else (item["code"], item["phrase"]))
            continue
        if item["kind"] not in ("INVITE", "TOKEN") or re.search(r"(?i);\s*tag\s*=", (first("to") or "").rpartition(">")[2]):
            continue  # a tag in To means a change to a call that is already up
        date = email.utils.parsedate_tz(first("date") or "")
        asserted = " , ".join(heads.get("p-asserted-identity", []))
        verstat = re.search(r"(?i)verstat\s*=\s*\"?([\w-]+)", asserted + " " + (first("from") or ""))
        call = {
            "call_id": call_id, "time": item["time"], "date": email.utils.mktime_tz(date) if date else None,
            "from": number_of(asserted) or number_of(first("from")), "to": number_of(first("to")),
            "sent_to": number_of(item.get("uri")), "identity": heads.get("identity", []),
            "verstat": verstat.group(1) if verstat else None, "answers": [], "sip": item["kind"] == "INVITE", "cut": item.get("cut", False),
        }
        same = by_id.setdefault(call_id, [])
        if any(old["identity"] == call["identity"] and old["sent_to"] == call["sent_to"] for old in same) and call_id:
            continue  # sent again, or seen twice
        same.append(call)
        calls.append(call)
    return calls, notes
