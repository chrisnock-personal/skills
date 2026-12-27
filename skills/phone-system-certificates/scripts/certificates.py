"""Read certificates and judge what they say. Used by check_certs.py. No network, standard library only."""
import base64
import binascii
import calendar
import hashlib
import ipaddress
import re
import time

DAY = 86400
MAX_FILE = 4 * 1024 * 1024
OUT_OF_DATE = (9, 10)  # OpenSSL: not valid yet, expired
SIGNATURES = {
    "2a864886f70d010104": "MD5", "2a864886f70d010105": "SHA-1", "2a8648ce3d0401": "SHA-1", "2b0e03021d": "SHA-1",
    "2a864886f70d01010b": "SHA-256", "2a864886f70d01010c": "SHA-384", "2a864886f70d01010d": "SHA-512",
    "2a864886f70d01010a": "RSA-PSS", "2a8648ce3d040302": "SHA-256", "2a8648ce3d040303": "SHA-384",
    "2a8648ce3d040304": "SHA-512", "2b6570": "Ed25519",
}
CURVES = {"2a8648ce3d030107": 256, "2b81040022": 384, "2b81040023": 521, "2b8104000a": 256, "2a8648ce3d030101": 192, "2b81040021": 224}
SERVER, CLIENT, ANY = "2b06010505070301", "2b06010505070302", "551d2500"
PEM = re.compile(rb"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----(.*?)-----END (?:TRUSTED |X509 )?CERTIFICATE-----", re.S)


class CannotCheck(Exception):
    """Something could not be read. Never reported as fine."""


# ---------- reading a certificate ----------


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


def clean(raw, encoding="utf-8"):
    """Text from a certificate, made safe for a report: no control characters, no Markdown table breaks."""
    text = raw.decode(encoding, "replace")
    return "".join(c for c in text if c.isprintable()).replace("|", "/").replace("`", "'").strip()[:120]


def der_name(raw):
    parts = {}
    for _, group in der_items(raw):
        for _, pair in der_items(group):
            oid, value = der_items(pair)[:2]
            parts.setdefault(oid[1].hex(), clean(value[1], "utf-16-be" if value[0] == 0x1E else "utf-8"))
    return parts.get("550403") or parts.get("55040a") or "(no name)"


def key_details(raw):
    """(kind, bits) of the public key."""
    algorithm, key = der_items(raw)[:2]
    oid = der_items(algorithm[1])
    if oid[0][1].hex() == "2a864886f70d010101":
        modulus = der_items(der_items(key[1][1:])[0][1])[0][1]
        return "RSA", int.from_bytes(modulus, "big").bit_length()
    if oid[0][1].hex() == "2a8648ce3d0201":
        return "EC", CURVES.get(oid[1][1].hex()) if len(oid) > 1 else None
    return "Ed25519" if oid[0][1].hex() == "2b6570" else "other", None


def read_certificate(der):
    """What a certificate says, as a dict. Raises CannotCheck if it is not one."""
    try:
        outer = der_items(der_items(der)[0][1])
        body = der_items(outer[0][1])
        if body[0][0] == 0xA0:
            body = body[1:]
        dates = der_items(body[3][1])
        cert = {
            "subject": der_name(body[4][1]), "issuer": der_name(body[2][1]), "subject_raw": body[4][1], "issuer_raw": body[2][1],
            "starts": der_date(dates[0]), "ends": der_date(dates[1]), "key": key_details(body[5][1]),
            "signature": SIGNATURES.get(der_items(outer[1][1])[0][1].hex(), "other"),
            "sha256": hashlib.sha256(der).hexdigest(), "dns": [], "uri": [], "ip": [], "uses": None, "ca": False,
            "key_id": None, "issuer_key_id": None, "issuer_url": False,
        }
        for tag, content in body[6:]:
            if tag != 0xA3:
                continue
            for _, extension in der_items(der_items(content)[0][1]):
                fields = der_items(extension)
                oid, value = fields[0][1].hex(), fields[-1][1]
                inner = der_items(value) if oid in ("551d11", "551d25", "551d13", "551d0e", "551d23", "2b06010505070101") else []
                if oid == "551d11":
                    for kind, name in der_items(inner[0][1]):
                        if kind == 0x82:
                            cert["dns"].append(clean(name).lower())
                        elif kind == 0x86:
                            cert["uri"].append(clean(name))
                        elif kind == 0x87 and len(name) in (4, 16):
                            cert["ip"].append(str(ipaddress.ip_address(name)))
                elif oid == "551d25":
                    cert["uses"] = [use.hex() for _, use in der_items(inner[0][1])]
                elif oid == "551d13":
                    flags = der_items(inner[0][1])
                    cert["ca"] = bool(flags and flags[0][0] == 1 and flags[0][1] != b"\0")
                elif oid == "551d0e":
                    cert["key_id"] = inner[0][1].hex()
                elif oid == "551d23":
                    cert["issuer_key_id"] = next((v.hex() for t, v in der_items(inner[0][1]) if t == 0x80), None)
                elif oid == "2b06010505070101":
                    cert["issuer_url"] = any(der_items(v)[0][1].hex() == "2b06010505073002" for _, v in der_items(inner[0][1]))
        return cert
    except (IndexError, ValueError) as exc:
        raise CannotCheck("the certificate is damaged or in an unknown form") from exc


def self_signed(cert):
    return cert["subject_raw"] == cert["issuer_raw"]


def issued(parent, child):
    """Whether parent looks like the issuer of child: names and key ids. The signature itself is not checked."""
    ids = parent["key_id"], child["issuer_key_id"]
    return parent["subject_raw"] == child["issuer_raw"] and (None in ids or ids[0] == ids[1])


def read_file(path):
    """(certificates, notes) from a PEM or DER file. Private key blocks are skipped, not decoded."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE + 1)
    except OSError as exc:
        raise CannotCheck("cannot read the file: %s" % (exc.strerror or "error"))
    if len(raw) > MAX_FILE:
        raise CannotCheck("the file is larger than 4 MB")
    blocks = PEM.findall(raw)
    notes = ["The file also holds a private key. It was skipped. Copy only the certificate when you share or move this file."] if b"PRIVATE KEY-----" in raw else []
    if blocks:
        try:
            ders = [base64.b64decode(b"".join(block.split()), validate=True) for block in blocks]
        except binascii.Error:
            raise CannotCheck("a certificate block in the file is damaged")
        if b"TRUSTED CERTIFICATE" in raw:  # OpenSSL adds its own data after the certificate
            ders = [der[:len(der) - len(tail(der))] for der in ders]
        return [read_certificate(der) for der in ders], notes
    if notes:
        raise CannotCheck("the file holds a private key and no certificate. Give the certificate file instead")
    if raw[:1] != b"\x30":
        raise CannotCheck("no certificate found (PEM and DER files can be read, .p12 and .pfx cannot)")
    return [read_certificate(raw)], notes


def tail(der):
    """Whatever follows the first DER item."""
    size, start = der[1], 2
    if size > 127:
        start, size = 2 + size - 128, int.from_bytes(der[2:2 + size - 128], "big")
    return der[start + size:]


# ---------- names ----------


def is_ip(name):
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def name_finding(cert, name, sip):
    """(level, text) for one name a phone or browser uses. SIP rules: RFC 5922 section 7."""
    if is_ip(name):
        if str(ipaddress.ip_address(name)) in cert["ip"]:
            return "ok", "The address %s is in the certificate." % name
        return "fail", "The address %s is not in the certificate. Use a name in the phones, or a certificate that lists the address." % name
    try:
        wanted = name.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return "fail", "%s is not a valid name." % name
    uris = [u.split(":", 1)[1].split(";")[0].lower() for u in cert["uri"] if re.match(r"(?i)sips?:[^@]+$", u)]
    if wanted in cert["dns"] or (sip and wanted in uris):
        return "ok", "The name %s is in the certificate." % name
    parent = wanted.partition(".")[2]
    if "." in parent and "*." + parent in cert["dns"]:
        if sip:
            return "warn", "%s is covered only by the wildcard *.%s. SIP does not allow wildcards (RFC 5922), so some phones and providers refuse it." % (name, parent)
        return "ok", "The name %s is covered by a wildcard." % name
    if not (cert["dns"] or cert["uri"] or cert["ip"]) and cert["subject"].lower() == wanted:
        return "warn", "%s is only in the old common name field. Many phones and all browsers now ignore that field." % name
    listed = ", ".join((cert["dns"] + cert["uri"] + cert["ip"])[:6]) or "none"
    return "fail", "The name %s is not in the certificate. It lists: %s." % (name, listed)


# ---------- judging ----------


def date_findings(cert, now, warn_days, fail_days, what="The certificate"):
    left = cert["ends"] - now
    day = time.strftime("%Y-%m-%d", time.gmtime(cert["ends"]))
    if cert["starts"] > now:
        return [("fail", "%s is not valid yet. Check the clock on this computer and on the phone system." % what)]
    if left < 0:
        return [("fail", "%s expired on %s." % (what, day))]
    level = "fail" if left < fail_days * DAY else "warn" if left < warn_days * DAY else "ok"
    return [(level, "%s ends on %s, in %d days." % (what, day, left // DAY))]


def strength_findings(cert, sip, leaf=True):
    found, (kind, bits) = [], cert["key"]
    who = "The certificate" if leaf else "The authority certificate %s" % cert["subject"]
    if bits and bits < (2048 if kind == "RSA" else 256):
        found.append(("fail", "%s has a weak %s key of %d bits." % (who, kind, bits)))
    if cert["signature"] in ("MD5", "SHA-1") and not self_signed(cert):
        found.append(("fail", "%s is signed with %s, which is no longer safe." % (who, cert["signature"])))
    if leaf and cert["uses"] is not None and ANY not in cert["uses"]:
        if SERVER not in cert["uses"]:
            found.append(("fail", "The certificate is not meant for servers, so phones can refuse it."))
        if sip and CLIENT not in cert["uses"]:
            found.append(("info", "The certificate is for servers only. That is fine for phones. If a SIP provider asks for your certificate when you call out (mutual TLS), it can refuse this one."))
    return found


def chain_findings(chain, now, warn_days, fail_days, sip):
    """Findings about the certificates after the first, in the order they were sent, and the last link that fits."""
    found, top, rest = [], chain[0], list(chain[1:])
    while not self_signed(top):
        parent = next((c for c in rest if issued(c, top)), None)
        if parent is None:
            break
        if parent is not rest[0]:
            found.append(("warn", "The certificates are not sent in order. Some phones cannot put them together."))
        rest.remove(parent)
        top = parent
        # The root at the top of the chain has its dates checked too: an expired root
        # makes the chain fail even though every certificate below it is in date (#32).
        found += [f for f in date_findings(parent, now, warn_days, fail_days, "The authority certificate %s" % parent["subject"]) if f[0] != "ok"]
        if not self_signed(parent):
            found += strength_findings(parent, sip, leaf=False)
    if rest:
        found.append(("info", "%d certificate(s) in the chain do not belong to it." % len(rest)))
    return list(dict.fromkeys(found)), top


def missing_finding(top, given, ca):
    """The finding for a chain whose last certificate has an issuer that is not known here."""
    where = "in the --ca file" if ca else "an authority this computer knows"
    text = "The chain stops at %s. Its issuer, %s, is not included and is not %s. " % (top["subject"], top["issuer"], where)
    if top["issuer_url"]:
        return "fail", text + "This is usually a missing intermediate: add the authority's intermediate certificate to the %s." % given
    if ca:
        return "fail", text + "Either an intermediate is missing, or this is the wrong --ca file."
    again = "If %s is your own authority, check again with its certificate as --ca; that certificate must be on every phone. " % top["issuer"]
    if top["ca"]:
        return "warn", text + again + "In that case nothing is missing here. If it is not, another intermediate is missing."
    return "fail", text + again + "If it is not, an intermediate is missing."


SELF = "Self-signed. Phones accept it only if this exact certificate was put on each of them, or if they do not check at all."
