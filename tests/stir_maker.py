"""Makes throwaway certificates, signed caller ID tokens, SIP messages and captures for the caller ID tests. Needs openssl."""
import base64
import json
import pathlib
import socket
import struct
import subprocess
import time

SPC = "3008a006160431323334"  # TNAuthList with provider code 1234
URL = "https://cert.example.com/sp.pem"
ORIGID = "123e4567-e89b-12d3-a456-426655440000"
CNF = """[req]
distinguished_name=dn
[dn]
[ca]
basicConstraints=critical,CA:TRUE
[leaf]
basicConstraints=critical,CA:FALSE
%s
"""


def openssl(*args, data=None):
    return subprocess.run(("openssl",) + args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout


def key(folder, name, curve="prime256v1"):
    path = pathlib.Path(folder, name + ".key")
    openssl("ecparam", "-name", curve, "-genkey", "-noout", "-out", str(path))
    return path


def date(when):
    return time.strftime("%Y%m%d%H%M%SZ", time.gmtime(when))


def cert(folder, name, issuer=None, ca=False, numbers=SPC, start=-86400, end=86400 * 30, curve="prime256v1", digest="-sha256", now=None):
    """Make name.pem, signed by issuer (or itself). start and end are seconds from now."""
    folder, now = pathlib.Path(folder), now or time.time()
    own = key(folder, name, curve)
    conf = folder / (name + ".cnf")
    conf.write_text(CNF % ("1.3.6.1.5.5.7.1.26=DER:" + numbers if numbers else "") + "[db]\ndatabase=%s\nnew_certs_dir=%s\nrand_serial=yes\npolicy=p\nunique_subject=no\n[p]\ncommonName=supplied\n" % (folder / (name + ".idx"), folder))
    (folder / (name + ".idx")).write_text("")
    openssl("req", "-new", "-key", str(own), "-subj", "/CN=" + name, "-config", str(conf), "-out", str(folder / (name + ".csr")))
    signer = ["-selfsign", "-keyfile", str(own)] if issuer is None else ["-cert", str(folder / (issuer + ".pem")), "-keyfile", str(folder / (issuer + ".key"))]
    openssl("ca", "-batch", "-notext", "-config", str(conf), "-name", "db", "-md", digest[1:], "-extensions", "ca" if ca else "leaf", "-startdate", date(now + start), "-enddate", date(now + end),
            "-in", str(folder / (name + ".csr")), "-out", str(folder / (name + ".pem")), *signer)
    return folder / (name + ".pem")


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def tidy(data):
    return json.dumps(data, separators=(",", ":"), sort_keys=True).encode()


def raw_signature(der):
    out, pos = b"", 2
    for _ in range(2):
        size = der[pos + 1]
        out += der[pos + 2:pos + 2 + size].lstrip(b"\0").rjust(32, b"\0")
        pos += 2 + size
    return out


def token(signer, head=None, body=None, der=False, dump=tidy, **changes):
    """A signed token. changes are put in the body; None removes a field."""
    head = {"alg": "ES256", "ppt": "shaken", "typ": "passport", "x5u": URL, **(head or {})}
    body = {"attest": "A", "dest": {"tn": ["442079460002"]}, "iat": int(time.time()), "orig": {"tn": "442079460001"}, "origid": ORIGID, **(body or {}), **changes}
    head, body = [{k: v for k, v in d.items() if v is not None} for d in (head, body)]
    signed = b64(dump(head)) + "." + b64(dump(body))
    signature = openssl("dgst", "-sha256", "-sign", str(signer), data=signed.encode())
    return signed + "." + b64(signature if der else raw_signature(signature))


def header(text, url=URL, ppt="shaken"):
    return "%s;info=<%s>;alg=ES256%s" % (text, url, ";ppt=" + ppt if ppt else "")


def invite(*identities, caller="+442079460001", called="+442079460002", sent_to=None, when=None, call_id="a1@example.com", extra=(), dated=True, body=""):
    lines = ["INVITE sip:%s@198.51.100.2 SIP/2.0" % (sent_to or called), "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1", "From: <sip:%s@example.com>;tag=1" % caller,
             "To: <sip:%s@example.com>" % called, "Call-ID: " + call_id, "CSeq: 1 INVITE", "Contact: <sip:192.0.2.1>", "Max-Forwards: 70"]
    if dated:
        lines.append(time.strftime("Date: %a, %d %b %Y %H:%M:%S GMT", time.gmtime(when or time.time())))
    return "\r\n".join(lines + list(extra) + ["Identity: " + i for i in identities] + ["Content-Length: %d" % len(body), "", body])


# ---------- captures ----------

A, B = socket.inet_aton("192.0.2.1"), socket.inet_aton("198.51.100.2")


def ipv4(payload, proto, offset=0, more=False, ident=7):
    return struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), ident, (0x2000 if more else 0) | offset // 8, 64, proto, 0) + A + B + payload


def ipv6(payload, proto):
    return struct.pack(">IHBB", 6 << 28, len(payload), proto, 64) + bytes(15) + b"\1" + bytes(15) + b"\2" + payload


def udp(data):
    return struct.pack(">HHHH", 5060, 5060, 8 + len(data), 0) + data


def tcp(data, seq, flags=0x18):
    return struct.pack(">HHIIBBHHH", 5060, 5060, seq % 2 ** 32, 0, 0x50, flags, 1000, 0, 0) + data


def pcap(packets, link=101, cut=None):
    """packets: [(time, bytes)]"""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    for when, data in packets:
        kept = data[:cut] if cut else data
        out += struct.pack("<IIII", int(when), int(when % 1 * 1e6), len(kept), len(data)) + kept
    return out


def pcapng(packets, link=101):
    def block(kind, body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", link, 0, 0))
    for when, data in packets:
        stamp = int(when * 1e6)
        out += block(6, struct.pack("<IIIII", 0, stamp >> 32, stamp & 0xFFFFFFFF, len(data), len(data)) + data)
    return out
