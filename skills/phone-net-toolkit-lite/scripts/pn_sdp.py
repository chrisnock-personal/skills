"""Read SDP offers and answers, from a file holding SDP or SIP messages. Encryption keys are never shown."""
import argparse
import ipaddress
import re

from pn_common import emit, fail, read_text
from pn_siplog import parse

STATIC = {"0": "PCMU/8000", "3": "GSM/8000", "4": "G723/8000", "8": "PCMA/8000", "9": "G722/8000",
          "13": "CN/8000", "18": "G729/8000"}
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                             "100.64.0.0/10", "169.254.0.0/16")]


def media_sections(lines):
    session = {"c": "", "direction": "sendrecv", "media": []}
    current = None
    for line in lines:
        key, value = line[:2], line[2:].strip()
        target = current if current is not None else session
        if key == "m=":
            parts = value.split()
            if len(parts) < 4:
                continue
            current = {"kind": parts[0], "port": parts[1].split("/")[0], "proto": parts[2], "formats": parts[3:],
                       "names": {}, "c": session["c"], "direction": session["direction"], "ptime": "",
                       "crypto": []}
            session["media"].append(current)
        elif key == "c=" and value.split():
            target["c"] = value.split()[-1].split("/")[0]
        elif key == "a=":
            if value in ("sendrecv", "sendonly", "recvonly", "inactive"):
                target["direction"] = value
            elif current is not None:
                rtpmap = re.match(r"rtpmap:(\d+)\s+(\S+)", value)
                if rtpmap:
                    current["names"][rtpmap[1]] = rtpmap[2]
                elif value.startswith("ptime:"):
                    current["ptime"] = value[6:]
                elif value.startswith("crypto:") and len(value.split()) > 1:
                    current["crypto"].append(value.split()[1])
    return session["media"]


def codecs(section):
    return [section["names"].get(f, STATIC.get(f, "payload %s" % f)) for f in section["formats"]]


def notes(section):
    out = []
    try:
        address = ipaddress.ip_address(section["c"])
    except ValueError:
        address = None
    if address and any(address.version == n.version and address in n for n in PRIVATE):
        out.append("private media address: audio fails one way if the other side is across the internet")
    if section["c"] in ("0.0.0.0", "::") or section["direction"] in ("sendonly", "inactive"):
        out.append("on hold or one-way by request (%s)" % section["direction"])
    if section["port"] == "0":
        out.append("port 0: this media stream is refused or turned off")
    if not any(c.lower().startswith("telephone-event") for c in codecs(section)) and section["kind"] == "audio":
        out.append("no telephone-event: keypad tones are not offered as RTP events")
    return out


def describe(lines, title="SDP"):
    out = [title]
    for section in media_sections(lines):
        out.append("  %s %s port %s, address %s, %s%s" % (
            section["kind"], section["proto"], section["port"], section["c"] or "?", section["direction"],
            ", ptime %s ms" % section["ptime"] if section["ptime"] else ""))
        out.append("    codecs: " + ", ".join(codecs(section)))
        if section["crypto"]:
            out.append("    SRTP keys offered (not shown): " + ", ".join(section["crypto"]))
        out += ["    note: " + n for n in notes(section)]
    return out


def report(text):
    found = [(m, m.body) for m in parse(text) if any(line.startswith("m=") for line in m.body)]
    if found:
        out = []
        for index, (message, body) in enumerate(found, 1):
            out += describe(body, "SDP %d, in %s (line %d)" % (index, message.label.split()[0], message.line))
    else:
        lines = [line.strip() for line in text.splitlines() if re.match(r"\s*[a-z]=", line)]
        if not any(line.startswith("m=") for line in lines):
            return None
        out = describe(lines)
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("file")
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    result = report(read_text(args.file))
    if result is None:
        fail("no SDP media line (m=) found in %s" % args.file)
    emit(result, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
