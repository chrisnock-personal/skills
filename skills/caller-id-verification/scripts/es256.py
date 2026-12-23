"""ES256 signatures and the certificates used to sign caller ID. No network, standard library only."""
import base64
import binascii
import calendar
import hashlib
import re
import time

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
EC_KEY, P256, ES256_CERT = "2a8648ce3d0201", "2a8648ce3d030107", "2a8648ce3d040302"
TN_LIST = "2b0601050507011a"  # 1.3.6.1.5.5.7.1.26, RFC 8226 section 9
MAX_FILE = 4 * 1024 * 1024
PEM = re.compile(rb"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----(.*?)-----END (?:TRUSTED |X509 )?CERTIFICATE-----", re.S)


class CannotCheck(Exception):
    """Something could not be read. Never reported as fine."""


# ---------- the signature (curve P-256, SHA-256) ----------


def on_curve(point):
    x, y = point
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x - 3 * x + B)) % P == 0


def _double(p):
    x, y, z = p
    if not y or not z:
        return 0, 1, 0
    yy = y * y % P
    s = 4 * x * yy % P
    m = 3 * (x - z * z) * (x + z * z) % P
    nx = (m * m - 2 * s) % P
    return nx, (m * (s - nx) - 8 * yy * yy) % P, 2 * y * z % P


def _add(p, q):
    if not p[2]:
        return q
    if not q[2]:
        return p
    z1, z2 = p[2] * p[2] % P, q[2] * q[2] % P
    u1, u2 = p[0] * z2 % P, q[0] * z1 % P
    s1, s2 = p[1] * z2 * q[2] % P, q[1] * z1 * p[2] % P
    if u1 == u2:
        return _double(p) if s1 == s2 else (0, 1, 0)
    h, r = (u2 - u1) % P, (s2 - s1) % P
    hh = h * h % P
    hhh, v = h * hh % P, u1 * hh % P
    nx = (r * r - hhh - 2 * v) % P
    return nx, (r * (v - nx) - s1 * hhh) % P, h * p[2] * q[2] % P


def verify(key, message, r, s):
    """Whether (r, s) is a signature of message by the public key (x, y)."""
    if not (0 < r < N and 0 < s < N and on_curve(key)):
        return False
    w = pow(s, -1, N)
    u, v = int.from_bytes(hashlib.sha256(message).digest(), "big") * w % N, r * w % N
    g, q = (G[0], G[1], 1), (key[0], key[1], 1)
    both, total = _add(g, q), (0, 1, 0)
    for bit in range(255, -1, -1):
        total = _double(total)
        pick = (u >> bit & 1) + 2 * (v >> bit & 1)
        if pick:
            total = _add(total, (None, g, q, both)[pick])
    if not total[2]:
        return False
    return total[0] * pow(total[2], -2, P) % P % N == r


# ---------- certificates ----------


def der_items(data):
    """The (tag, content) pairs in a piece of DER."""
    items, pos = [], 0
    while pos < len(data):
        head = data[pos:pos + 2]
        if len(head) < 2:
            raise ValueError("cut short")
        length, pos = head[1], pos + 2
        if length > 127:
            extra = length - 128
            if not 0 < extra < 5 or pos + extra > len(data):
                raise ValueError("bad length")
            length, pos = int.from_bytes(data[pos:pos + extra], "big"), pos + extra
        if pos + length > len(data):
            raise ValueError("cut short")
        items.append((head[0], data[pos:pos + length]))
        pos += length
    return items


def der_date(item):
    text = item[1].decode("ascii")
    if item[0] == 0x17:
        text = ("19" if text[:2] >= "50" else "20") + text
    if not re.fullmatch(r"\d{14}Z", text):
        raise ValueError("bad date")
    return calendar.timegm(time.strptime(text, "%Y%m%d%H%M%SZ"))


def clean(text, limit=120):
    """Text from a call or certificate, safe in a report: no control characters, no Markdown."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return "".join(c for c in str(text) if c.isprintable()).replace("|", "/").replace("`", "'").strip()[:limit]


def der_name(raw):
    parts = {}
    for _, group in der_items(raw):
        for _, pair in der_items(group):
            oid, value = der_items(pair)[:2]
            parts.setdefault(oid[1].hex(), clean(value[1].decode("utf-16-be" if value[0] == 0x1E else "utf-8", "replace")))
    return parts.get("550403") or parts.get("55040a") or "(no name)"


def tn_entries(value):
    """The TNAuthList as [("code", text), ("range", first, count), ("number", text)]. RFC 8226 section 9."""
    entries = []
    for tag, content in der_items(der_items(value)[0][1]):
        kind = tag & 0x1F
        if tag & 0xC0 != 0x80 or kind > 2:
            raise ValueError("bad entry")
        inner = der_items(content) if tag & 0x20 else [(0x16, content)]
        if kind == 1:
            first, count = der_items(inner[0][1]) if inner[0][0] == 0x30 else inner
            entries.append(("range", clean(first[1]), int.from_bytes(count[1], "big")))
        else:
            entries.append(("number" if kind else "code", clean(inner[0][1])))
    return entries


def read_certificate(der):
    try:
        outer = der_items(der_items(der)[0][1])
        head = 1 + (1 if der[1] < 128 else 1 + der[1] - 128)  # length of the outer header
        size = der_items(der[head:])[0]
        signed = der[head:head + _span(der[head:])]
        body = der_items(size[1])
        if body[0][0] == 0xA0:
            body = body[1:]
        dates, (algorithm, key) = der_items(body[3][1]), der_items(body[5][1])[:2]
        kind = [v.hex() for _, v in der_items(algorithm[1])]
        point = None
        if kind[:2] == [EC_KEY, P256] and len(key[1]) == 66 and key[1][1] == 4:
            point = int.from_bytes(key[1][2:34], "big"), int.from_bytes(key[1][34:], "big")
        cert = {
            "subject": der_name(body[4][1]), "issuer": der_name(body[2][1]), "subject_raw": body[4][1], "issuer_raw": body[2][1],
            "starts": der_date(dates[0]), "ends": der_date(dates[1]), "key": point, "signed": signed, "der": der,
            "signature": None, "ca": False, "numbers": None, "revocation": False,
        }
        if der_items(outer[1][1])[0][1].hex() == ES256_CERT:
            pair = der_items(der_items(outer[2][1][1:])[0][1])
            cert["signature"] = int.from_bytes(pair[0][1], "big"), int.from_bytes(pair[1][1], "big")
        for tag, content in body[6:]:
            for _, extension in der_items(der_items(content)[0][1]) if tag == 0xA3 else []:
                fields = der_items(extension)
                oid, value = fields[0][1].hex(), fields[-1][1]
                if oid == "551d13":
                    flags = der_items(der_items(value)[0][1])
                    cert["ca"] = bool(flags and flags[0][0] == 1 and flags[0][1] != b"\0")
                elif oid == TN_LIST:
                    cert["numbers"] = tn_entries(value)
                elif oid == "551d1f":
                    cert["revocation"] = True
        return cert
    except (IndexError, ValueError) as exc:
        raise CannotCheck("a certificate is damaged or in an unknown form") from exc


def _span(der):
    """Length of the first DER item with its header."""
    size, start = der[1], 2
    if size > 127:
        start, size = 2 + size - 128, int.from_bytes(der[2:2 + size - 128], "big")
    return start + size


def read_file(path):
    """Certificates from a PEM or DER file. Private keys are skipped, not decoded."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE + 1)
    except OSError as exc:
        raise CannotCheck("cannot read %s: %s" % (clean(path), exc.strerror or "error"))
    if len(raw) > MAX_FILE:
        raise CannotCheck("%s is larger than 4 MB" % clean(path))
    blocks = PEM.findall(raw)
    try:
        ders = [base64.b64decode(b"".join(block.split()), validate=True) for block in blocks]
    except binascii.Error:
        raise CannotCheck("a certificate block in %s is damaged" % clean(path))
    if not ders:
        if raw[:1] != b"\x30":
            raise CannotCheck("no certificate found in %s (PEM and DER files can be read)" % clean(path))
        ders = [raw]
    return [read_certificate(der) for der in ders]


def signed_by(child, parent):
    """True, False, or None when the signature is of a kind this script cannot check."""
    if child["issuer_raw"] != parent["subject_raw"]:
        return False
    if child["signature"] is None or parent["key"] is None:
        return None
    return verify(parent["key"], child["signed"], *child["signature"])


def find_chain(leaf, others, trusted):
    """(state, chain). State: "trusted", "unknown" (some link cannot be checked) or "broken"."""
    chain, unsure = [leaf], False
    roots = {c["der"] for c in trusted}
    while len(chain) < 8:
        top = chain[-1]
        if top["der"] in roots:
            return ("unknown" if unsure else "trusted"), chain
        found = None
        for candidate in list(trusted) + list(others):
            if candidate["ca"] and all(candidate is not c for c in chain):
                answer = signed_by(top, candidate)
                if answer or (answer is None and found is None):
                    found = candidate, answer
                if answer:
                    break
        if not found:
            return "broken", chain
        unsure = unsure or found[1] is None
        chain.append(found[0])
    return "broken", chain
