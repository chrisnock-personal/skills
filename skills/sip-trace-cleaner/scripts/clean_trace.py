#!/usr/bin/env python3
"""Rewrite a SIP text log for sharing. Keeps only what it understands; drops the rest."""
import argparse
import collections
import re
import sys

METHODS = "INVITE ACK BYE CANCEL OPTIONS REGISTER PRACK SUBSCRIBE NOTIFY PUBLISH INFO REFER MESSAGE UPDATE".split()
REASONS = {100: "Trying", 180: "Ringing", 183: "Session Progress", 200: "OK", 202: "Accepted", 302: "Moved Temporarily",
           400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 407: "Proxy Authentication Required",
           408: "Request Timeout", 480: "Temporarily Unavailable", 481: "Call/Transaction Does Not Exist",
           486: "Busy Here", 487: "Request Terminated", 488: "Not Acceptable Here", 491: "Request Pending",
           500: "Server Internal Error", 503: "Service Unavailable", 603: "Decline"}
START = re.compile(r"(?:(%s) ((?:sips?|tel):\S+) SIP/2\.0|SIP/2\.0 (\d{3})(?: .*)?)\s*$" % "|".join(METHODS))
COMPACT = {"f": "from", "t": "to", "i": "call-id", "m": "contact", "v": "via", "c": "content-type",
           "l": "content-length", "k": "supported", "r": "refer-to", "b": "referred-by"}
IDENTITY = {n.lower(): n for n in ("From To Contact P-Asserted-Identity P-Preferred-Identity Diversion Remote-Party-ID "
                                   "History-Info Refer-To Referred-By Route Record-Route Path P-Called-Party-ID").split()}
TOKENS = {n.lower(): n for n in "Allow Supported Require Content-Type Allow-Events".split()}
NUMERIC = {n.lower(): n for n in "Max-Forwards Expires Min-Expires Session-Expires Min-SE RSeq".split()}
KNOWN_DROPPED = set("authorization proxy-authorization www-authenticate proxy-authenticate user-agent server subject "
                    "organization date reason warning identity call-info alert-info geolocation accept".split())
ADDR = re.compile(r"^[A-Za-z0-9._-]+$|^\[[0-9A-Fa-f:.]+\]$")
CAPTURE_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")


class Fakes:
    def __init__(self):
        self.maps = collections.defaultdict(dict)

    def get(self, kind, value, make):
        m = self.maps[kind]
        if value not in m:
            m[value] = make(len(m) + 1)
        return m[value]

    def host(self, h):
        h = h.strip("[]").lower().rstrip(".")
        if h in ("0.0.0.0", "::"):
            return h
        if ":" in h:
            return self.get("ipv6 address", h, lambda i: "2001:db8::%x" % i)
        if re.match(r"^\d+(\.\d+){3}$", h):
            def v4(i):
                nets = ("192.0.2", "198.51.100", "203.0.113")
                if i <= 762:
                    return "%s.%d" % (nets[(i - 1) // 254], (i - 1) % 254 + 1)
                return "198.18.%d.%d" % divmod(i - 763, 256)
            return self.get("ipv4 address", h, v4)
        return self.get("host name", h, lambda i: "host%d.example.com" % i)

    def user(self, u):
        u = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), u).split(";")[0]
        digits = re.sub(r"[\s().+-]", "", u)
        if digits.isdigit():
            if len(digits) <= 6:
                return self.get("extension", digits, lambda i: "ext%d" % i)
            return self.get("phone number", digits, lambda i: "+999%09d" % i)
        return self.get("user name", u.lower(), lambda i: "user%d" % i)


def uri(text, f):
    m = re.match(r"(sips?|tel):(.*)$", text.strip(), re.I)
    if not m:
        return None
    scheme, rest = m.group(1).lower(), m.group(2).split("?")[0]
    if scheme == "tel":
        return "tel:" + f.user(rest)
    user = None
    if "@" in rest:
        user, rest = rest.rsplit("@", 1)
        user = user.split(":")[0]
    parts = rest.split(";")
    hm = re.match(r"(\[[^\]]+\]|[^:]+)(?::(\d{1,5}))?$", parts[0])
    if not hm or not ADDR.match(hm.group(1)):
        return None
    host = f.host(hm.group(1))
    out = scheme + ":" + (f.user(user) + "@" if user else "") + ("[%s]" % host if ":" in host else host)
    if hm.group(2):
        out += ":" + hm.group(2)
    for p in parts[1:]:
        if re.match(r"(?i)(lr|transport=(udp|tcp|tls))$", p):
            out += ";" + p
    return out


def identity(value, f):
    items = re.findall(r'(?:"(?:\\.|[^"\\])*"|<[^>]*>|[^,"<])+', value)
    out = []
    for item in items:
        item = item.strip()
        if item == "*":
            out.append("*")
            continue
        m = re.match(r'^(.*?)<([^>]*)>(.*)$', item)
        if m:
            name, target, params = m.group(1).strip().strip('"'), m.group(2), m.group(3)
        else:
            name, params = "", ""
            target, _, rest = item.partition(";")
            params = ";" + rest if rest else ""
        new = uri(target, f)
        if new is None:
            return None
        label = '"%s" ' % f.get("display name", name, lambda i: "Person %d" % i) if name else ""
        tag = re.search(r";\s*tag=([^;,\s]+)", params)
        out.append(label + "<" + new + ">" + (";tag=" + f.get("tag", tag.group(1), lambda i: "tag%d" % i) if tag else ""))
    return ", ".join(out) if out else None


def via(value, f):
    out = []
    for item in value.split(","):
        m = re.match(r"\s*SIP/2\.0/(UDP|TCP|TLS|WS|WSS)\s+(\[[^\]]+\]|[^;:\s]+)(?::(\d{1,5}))?(.*)$", item, re.I)
        if not m or not ADDR.match(m.group(2)):
            return None
        host = f.host(m.group(2))
        s = "SIP/2.0/%s %s" % (m.group(1).upper(), "[%s]" % host if ":" in host else host)
        if m.group(3):
            s += ":" + m.group(3)
        b = re.search(r";branch=([^;\s]+)", m.group(4))
        if b:
            s += ";branch=" + f.get("branch", b.group(1), lambda i: "z9hG4bK-%d" % i)
        out.append(s)
    return ", ".join(out)


def sdp_line(line, f):
    """Return the safe form of an SDP line, or None to drop it."""
    if re.match(r"^(v=0|t=0 0)$", line):
        return line
    m = re.match(r"^([oc])=.*IN IP([46]) (\S+?)(/\d+)*$", line)
    if m and ADDR.match(m.group(3).replace(":", "")):
        addr = f.host(m.group(3))
        ver = "6" if ":" in addr else "4"
        return ("o=- 1 1 IN IP%s %s" if m.group(1) == "o" else "c=IN IP%s %s") % (ver, addr)
    if line.startswith("s="):
        return "s=-"
    safe = (r"m=(audio|video|image|application) \d{1,5}(/\d+)? (RTP/S?AVPF?|UDP/TLS/RTP/SAVPF?|udptl|UDPTL|TCP)( (\d{1,3}|t38|T38))+",
            r"b=(AS|CT|TIAS):\d+", r"a=(sendrecv|sendonly|recvonly|inactive|rtcp-mux)", r"a=(ptime|maxptime):\d+",
            r"a=rtcp:\d+", r"a=silenceSupp:(on|off)( -)*",
            r"a=rtpmap:\d+ (?i:PCMU|PCMA|G722|G729|GSM|iLBC|opus|telephone-event|CN|H264|VP8|G726-32|AMR|AMR-WB)/\d+(/\d)?",
            r"a=fmtp:\d+ ([0-9,-]+|((annexb|mode|useinbandfec|usedtx|maxplaybackrate|minptime|octet-align)=(yes|no|\d+);? ?)+)",
            r"a=T38(FaxVersion|MaxBitRate|FaxMaxBuffer|FaxMaxDatagram|FaxMaxIFP):\d+",
            r"a=T38Fax(RateManagement:(transferredTCF|localTCF)|UdpEC:(t38UDPRedundancy|t38UDPFEC|t38UDPNoEC)|FillBitRemoval(:[01])?|TranscodingMMR(:[01])?|TranscodingJBIG(:[01])?)")
    return line if any(re.match(p + "$", line) for p in safe) else None


def message(start, headers, body, f, report):
    m = START.match(start)
    if m.group(1):
        target = uri(m.group(2), f) or "sip:host.invalid"
        out = ["%s %s SIP/2.0" % (m.group(1), target)]
    else:
        out = ["SIP/2.0 %s %s" % (m.group(3), REASONS.get(int(m.group(3)), "Reason"))]
    sdp = False
    for raw in headers:
        name, sep, value = raw.partition(":")
        key, value = name.strip().lower(), value.strip()
        key = COMPACT.get(key, key)
        new = None
        if key in IDENTITY:
            v = identity(value, f)
            new = v and "%s: %s" % (IDENTITY[key], v)
        elif key == "via":
            v = via(value, f)
            new = v and "Via: " + v
        elif key == "call-id":
            new = "Call-ID: " + f.get("Call-ID", value, lambda i: "call%d@example.com" % i)
        elif key == "cseq" and re.match(r"\d{1,10} (%s)$" % "|".join(METHODS), value):
            new = "CSeq: " + value
        elif key in NUMERIC and re.match(r"\d{1,7}(;refresher=(uac|uas))?$", value):
            new = "%s: %s" % (NUMERIC[key], value)
        elif key == "content-length":
            continue
        elif key in TOKENS:
            known = set(METHODS) | {"100rel", "timer", "replaces", "path", "gruu", "outbound", "application/sdp",
                                    "refer", "dialog", "message-summary", "presence"}
            words = [w.strip() for w in value.split(",")]
            kept = [w for w in words if w in known]
            if key == "content-type":
                sdp = value.lower() == "application/sdp"
            new = kept and "%s: %s" % (TOKENS[key], ", ".join(kept))
        if new:
            out.append(new)
        elif sep:
            report["dropped header: " + (key if key in KNOWN_DROPPED or key in IDENTITY or key == "via" else "other")] += 1
        else:
            report["dropped line inside a message"] += 1
    lines = []
    if sdp:
        for line in body:
            new = sdp_line(line.strip(), f)
            if new:
                lines.append(new)
            else:
                report["dropped SDP line"] += 1
    elif body:
        report["dropped body (not SDP)"] += 1
    out.append("Content-Length: %d" % sum(len(x) + 2 for x in lines))
    return out + [""] + lines + ([""] if lines else [])


def clean(text):
    f, report, out = Fakes(), collections.Counter(), []
    lines = text.replace("\r", "").split("\n")
    i = 0

    def start_at(line):
        m = re.search(r"(?:(?:%s) (?:sips?|tel):|SIP/2\.0 \d{3})" % "|".join(METHODS), line)
        return m and START.match(line[m.start():]) and line[m.start():]

    while i < len(lines):
        start = start_at(lines[i])
        if not start:
            if lines[i].strip():
                report["dropped log line outside a message"] += 1
                t = re.search(r"\b([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d{1,6})?\b", lines[i])
                if t:
                    out.append("# time " + t.group(0))
            i += 1
            continue
        i += 1
        headers = []
        while i < len(lines) and lines[i].strip() and not start_at(lines[i]):
            if lines[i][0] in " \t" and headers:
                headers[-1] += " " + lines[i].strip()
            elif re.match(r"^[A-Za-z][A-Za-z0-9-]*[ \t]*:", lines[i]):
                headers.append(lines[i])
            else:
                break
            i += 1
        body = []
        if i < len(lines) and not lines[i].strip():
            j = i + 1
            while j < len(lines) and re.match(r"^[a-z]=", lines[j]):
                body.append(lines[j])
                j += 1
            if body:
                i = j
        report["SIP messages rewritten"] += 1
        out += message(start, headers, body, f, report) + [""]
    return "\n".join(out), f, report


def leaks(output, fakes):
    """Original values still present in the output (compared, never printed)."""
    made = {v for m in fakes.maps.values() for v in m.values()}
    found = collections.Counter()
    low = output.lower()
    for kind, m in fakes.maps.items():
        for value in m:
            v = value.lower()
            if value in made or len(v) < (5 if v.isdigit() else 4):
                continue
            if re.search(r"(?<![a-z0-9.])%s(?![a-z0-9]|\.\d)" % re.escape(v), low):
                found[kind] += 1
    return found


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("log")
    p.add_argument("-o", "--output", required=True)
    a = p.parse_args(argv)
    with open(a.log, "rb") as h:
        data = h.read()
    if data[:4] in CAPTURE_MAGIC or b"\0" in data:
        print("This is a capture or binary file. This tool reads SIP text logs only. Nothing was written.", file=sys.stderr)
        return 2
    output, fakes, report = clean(data.decode("utf-8", "replace"))
    if not report["SIP messages rewritten"]:
        print("No SIP messages found (encrypted or another format?). Nothing was written.", file=sys.stderr)
        return 2
    found = leaks(output, fakes)
    if found:
        print("Stopped: original values still in the result (%s). Nothing was written." %
              ", ".join("%s: %d" % kv for kv in found.items()), file=sys.stderr)
        return 1
    with open(a.output, "x", encoding="utf-8") as h:
        h.write(output + "\n")
    print("Replaced with fake values (distinct originals):")
    for kind, m in sorted(fakes.maps.items()):
        print("  %s: %d" % (kind, len(m)))
    print("Rewritten and dropped:")
    for k, v in sorted(report.items()):
        print("  %s: %d" % (k, v))
    print("This does not prove the file is safe. Read it yourself before sharing it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
