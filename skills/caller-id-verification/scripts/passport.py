"""Decode a SIP Identity header (a signed caller ID token, "PASSporT") and judge it. No network."""
import base64
import binascii
import json
import re
import time

from es256 import clean, find_chain, verify

KINDS = {"shaken": "caller ID signature (SHAKEN)", "div": "forwarded-call signature (div)", "div-o": "forwarded-call signature, nested (div-o)",
         "rcd": "caller name and logo (rcd)", "rph": "emergency or priority mark (rph)", None: "basic caller ID signature"}
LEVELS = {
    "A": ("ok", "Level A: the signing provider says it knows the caller and that the caller may use this number."),
    "B": ("warn", "Level B: the signing provider knows its customer, but does not confirm that the customer may use this number."),
    "C": ("warn", "Level C: the signing provider only passed the call on and does not know who made it. This is the weakest level."),
}


class Damaged(Exception):
    """The header is not a usable token. The text says why."""


def digits(number, country=None):
    """(number as in a token: digits with country code, whether that is certain). RFC 8224 section 8.3."""
    number = number.split(";")[0]
    plain = re.sub(r"[^0-9*#]", "", number)
    if not re.fullmatch(r"\+?[0-9*#().\s-]+", number.strip()) or not plain:
        return number.strip().lower(), True
    if number.strip().startswith("+"):
        return plain, True
    if not country:
        return plain, False
    if country == "1":
        return ("1" + plain if len(plain) == 10 else plain[3:] if plain.startswith("011") else plain), True
    if plain.startswith("00"):
        return plain[2:], True
    return (country + plain[1:] if plain.startswith("0") else plain), True


def compare(number, signed, country):
    """True, False or None (they differ only in how the country code is written)."""
    mine, sure = digits(number, country)
    theirs = [digits("+" + s.lstrip("+") if s[:1].isdigit() or s[:1] == "+" else s)[0] for s in signed]
    if mine in theirs:
        return True
    short = mine.lstrip("0")
    if not sure and len(short) >= 7 and any(t.lstrip("0").endswith(short) or short.endswith(t.lstrip("0")) for t in theirs if len(t) >= 7):
        return None
    return False


def unpack(part):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", part) or len(part) % 4 == 1:
        raise Damaged("it is not valid base64url text")
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def no_repeats(pairs):
    if len({k for k, _ in pairs}) != len(pairs):
        raise Damaged("a field is in the token twice")
    return dict(pairs)


def read_json(raw, what):
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=no_repeats)
    except (ValueError, RecursionError):
        raise Damaged("the %s of the token cannot be read" % what)
    if not isinstance(data, dict):
        raise Damaged("the %s of the token cannot be read" % what)
    return data


def tidy(data):
    return json.dumps(data, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def split_header(value):
    """One Identity line can hold several values, separated by commas."""
    return [v.strip() for v in re.split(r",\s*(?=[\w-]*\.[\w-]*\.[\w-]+\s*(?:;|$))", value) if v.strip()]


def decode(value):
    """A token as a dict with head, body, signature and the header parameters."""
    token, _, rest = value.strip().partition(";")
    params = {}
    for found in re.finditer(r"([\w-]+)\s*=\s*(<[^>]*>|\"[^\"]*\"|[^;\s]+)", rest):
        params.setdefault(found.group(1).lower(), found.group(2).strip("<>\""))
    parts = token.strip().strip('"').split(".")
    if len(parts) != 3:
        old = "It looks like the older form from before 2018 (RFC 4474), which nothing checks any more" if len(parts) == 1 else "it does not have three parts"
        raise Damaged(old)
    out = {"params": params, "short": not (parts[0] and parts[1]), "head": {}, "body": {}, "signed": ".".join(parts[:2]).encode("ascii", "replace")}
    if not out["short"]:
        out["head_raw"], out["body_raw"] = unpack(parts[0]), unpack(parts[1])
        out["head"], out["body"] = read_json(out["head_raw"], "first part"), read_json(out["body_raw"], "second part")
    try:
        out["signature"] = unpack(parts[2])
    except (Damaged, binascii.Error):
        raise Damaged("the signature part is not valid base64url text")
    kind = out["head"].get("ppt", params.get("ppt"))
    if kind is not None and not isinstance(kind, str):
        raise Damaged("its type (ppt) is not text")
    out["ppt"] = kind
    out["url"] = out["head"].get("x5u") if isinstance(out["head"].get("x5u"), str) else params.get("info")
    return out


def named(body, key):
    """Numbers and addresses under orig, dest or div, as a list of text."""
    part = body.get(key)
    values = []
    for name in ("tn", "uri"):
        value = part.get(name) if isinstance(part, dict) else None
        values += value if isinstance(value, list) else [value] if value is not None else []
    return [v for v in values if isinstance(v, str)] if all(isinstance(v, str) for v in values) else []


def day(stamp):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(stamp))
    except (OverflowError, OSError, ValueError):
        return "an impossible date"


# ---------- findings: (level, text). Levels: ok, info, warn, fail, unknown ----------


def form_findings(token):
    found, head, body, params, ppt = [], token["head"], token["body"], token["params"], token["ppt"]
    if token["short"]:
        if ppt == "shaken":
            return [("fail", "The token is sent in its short form. SHAKEN needs the full form, so the far end refuses it.")]
        return [("unknown", "The token is sent in its short form, which this script does not check.")]
    if head.get("alg") != "ES256" or params.get("alg", "ES256") != "ES256":
        found.append(("fail", "The token does not use the ES256 signature method, the only one allowed here."))
    if head.get("typ") != "passport":
        found.append(("fail", "The token is not marked as a caller ID token (typ must be passport)."))
    if not isinstance(head.get("x5u"), str):
        found.append(("fail", "The token does not say where its certificate is (x5u)."))
    elif "info" in params and params["info"] != head["x5u"]:
        found.append(("fail", "The certificate address in the header (info) is not the one inside the token (x5u)."))
    elif not re.match(r"https://[^/\s]+/", head["x5u"]):
        found.append(("fail" if ppt == "shaken" else "warn", "The certificate address is not a normal https address, so most systems will not fetch it."))
    elif ppt == "shaken" and not re.fullmatch(r"https://[^/:@?#;]+(:(443|8443))?/[^@?#;]*", head["x5u"]):
        found.append(("warn", "The certificate address has an unusual port, a question mark or a login part. SHAKEN allows only plain addresses on port 443 or 8443, so some systems will not fetch it."))
    if params and "info" not in params:
        found.append(("fail", "The Identity header has no info part, which is required."))
    if params.get("ppt", ppt) != ppt:
        found.append(("fail", "The type in the header (ppt) is not the type inside the token."))
    for key in ("orig", "dest") + (("div",) if ppt in ("div", "div-o") else ()):
        if not named(body, key):
            found.append(("fail", "The token has no usable %s number." % {"orig": "caller", "dest": "called", "div": "forwarding"}[key]))
    if type(body.get("iat")) is not int:
        found.append(("fail", "The token has no usable time (iat)."))
    if ppt == "shaken":
        if not isinstance(body.get("origid"), str) or not re.fullmatch(r"(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", body["origid"]):
            found.append(("fail", "The token has no valid origination id (origid), which SHAKEN requires."))
        for number in named(body, "orig")[:1]:
            if number.startswith("+"):
                found.append(("warn", "The caller number in the token starts with a plus sign. It must be digits only."))
            elif number.startswith("0"):
                found.append(("warn", "The caller number in the token has no country code, so the far end may not match it to the call."))
    if (tidy(head), tidy(body)) != (token["head_raw"], token["body_raw"]):
        found.append(("warn", "The fields are not in the fixed order and spacing that the standard asks for. Systems that rebuild the token will say the signature is wrong."))
    return found


def level_finding(token):
    level = token["body"].get("attest")
    if token["ppt"] != "shaken" or token["short"]:
        return []
    return [LEVELS.get(level) if isinstance(level, str) and level in LEVELS else ("fail", "The token has no valid level. It must be A, B or C.")]


def time_findings(token, when, source, max_age):
    made = token["body"].get("iat")
    if type(made) is not int:
        return []
    if when is None:
        return [("unknown", "Signed at %s. The time of the call is not known, so freshness was not checked. Give it with --time." % day(made))]
    age = when - made
    if age > max_age:
        return [("fail", "The token was %d seconds old when the call was made (limit %d). The far end treats it as out of date. Usual causes: a wrong clock at the signer, or a token used again." % (age, max_age))]
    if age < -max_age:
        return [("fail", "The token is dated %d seconds after the call. A clock is wrong, at the signer or here." % -age)]
    text = "The token is fresh: %d seconds between signing and the call, by the %s." % (abs(age), source)
    if age > 15:
        text += " Some systems allow only 15 seconds."
    return [("ok", text)]


def number_findings(token, call, country, chain_from=None):
    """Compare the token with the call. chain_from: called number that forwarding tokens explain."""
    found, body = [], token["body"]
    pairs = [("caller", [call["from"]], named(body, "orig"))]
    if token["ppt"] in ("shaken", None, "div", "div-o") and not chain_from:
        pairs.append(("called", [call["to"], call["sent_to"]], named(body, "dest")))
    for what, numbers, signed in pairs:
        numbers = [n for n in numbers if n]
        if not signed:
            continue
        answers = [compare(n, signed, country) for n in numbers]
        if not answers:
            found.append(("unknown", "The %s number of the call is not known here, so it was not compared." % what))
        elif True in answers:
            found.append(("ok", "The %s number in the call is the signed one." % what))
        elif None in answers:
            found.append(("unknown", "The %s number looks the same but is written without its country code. Check again with --country." % what))
        else:
            found.append(("fail", "The %s number in the call is not the one that was signed. It was changed after signing, or written in a form the far end cannot match." % what))
    if chain_from:
        found.append(("ok", "The call was forwarded, and the forwarding signature explains the new called number."))
    return found


def certificate_findings(token, files, trusted, when):
    """Check the signature with the given certificates. files: [(address or None, certificates)]."""
    if token["short"]:
        return [], None
    signature = token["signature"]
    if len(signature) != 64:
        kind = " It looks like the DER form that OpenSSL makes by default." if signature[:1] == b"\x30" else ""
        return [("fail", "The signature has the wrong size: %d bytes, must be 64.%s" % (len(signature), kind))], None
    bound = [f for f in files if f[0] is not None and f[0] == token["url"]]
    usable = bound or [f for f in files if f[0] is None]
    if not usable:
        return [("unknown", "The signature was not checked: no certificate was given for this token.")], None
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    keys = [(c, group) for _, group in usable for c in group if c["key"]]
    match = next(((c, group) for c, group in keys if not c["ca"] and verify(c["key"], token["signed"], r, s)), None)
    match = match or next(((c, group) for c, group in keys if c["ca"] and verify(c["key"], token["signed"], r, s)), None)
    if not match:
        if not keys:
            return [("fail", "The certificate has no P-256 key, so it cannot be used to sign caller ID.")], None
        return [("fail", "The signature does not fit the given certificate. Either the token was changed or badly signed, or this is not the certificate at the address in the token.")], None
    cert, group = match
    found = [("ok", "The signature is right for the certificate of %s." % cert["subject"])]
    at = when if when is not None else token["body"].get("iat")
    if type(at) not in (int, float) or not cert["starts"] <= at <= cert["ends"]:
        found.append(("fail", "The certificate was not valid at the time of the call (%s to %s)." % (day(cert["starts"]), day(cert["ends"]))))
    if cert["ca"]:
        found.append(("fail", "The token is signed with the certificate of an authority. It must be one issued to a provider."))
    found += allowed_findings(token, cert)
    if not trusted:
        found.append(("unknown", "Who issued the certificate (%s) was not checked. Give the list of approved authorities with --ca." % cert["issuer"]))
        return found, cert
    state, chain = find_chain(cert, [c for c in group if c is not cert], trusted)
    if state == "trusted":
        old = [c["subject"] for c in chain[1:] if type(at) in (int, float) and not c["starts"] <= at <= c["ends"]]
        found.append(("fail", "The authority certificate %s was not valid at the time of the call." % old[0]) if old
                     else ("ok", "The certificate comes from an authority in the --ca file."))
    elif state == "unknown":
        found.append(("unknown", "One certificate in the chain uses a signature this script cannot check, so the authority is not confirmed."))
    else:
        found.append(("fail", "The certificate does not lead to an authority in the --ca file. An intermediate is missing, or the authority is not approved."))
    return found, cert


def allowed_findings(token, cert):
    """What the certificate may sign (TNAuthList, RFC 8226)."""
    entries = cert["numbers"]
    if not entries:
        return [("fail" if token["ppt"] in ("shaken", "div", "div-o") else "info", "The certificate does not say which provider or numbers it is for (TNAuthList), so SHAKEN systems refuse it.")]
    codes = [e[1] for e in entries if e[0] == "code"]
    if codes:
        return [("info", "The certificate belongs to provider code %s." % ", ".join(codes[:5]))]
    signer = named(token["body"], "div" if token["ppt"] in ("div", "div-o") else "orig")[:1]
    number = digits(signer[0])[0] if signer else ""
    for entry in entries:
        first = digits(entry[1])[0]
        if entry[0] == "number" and first == number:
            return [("ok", "The certificate covers this number.")]
        if entry[0] == "range" and first.isdigit() and number.isdigit() and len(first) == len(number) and 0 <= int(number) - int(first) < entry[2]:
            return [("ok", "The certificate covers this number.")]
    return [("fail", "The certificate is not for this number.")]


def forwarding(tokens, call, country):
    """The set of tokens whose old called number is explained by forwarding tokens (RFC 8946)."""
    steps = [t for t in tokens if t["ppt"] == "div" and named(t["body"], "div") and named(t["body"], "dest")]
    targets = [n for n in (call["sent_to"], call["to"]) if n]
    explained = []
    for token in tokens:
        if token["ppt"] not in ("shaken", None, "div") or token["short"]:
            continue
        at, left, moved = named(token["body"], "dest"), [s for s in steps if s is not token], False
        while not any(compare(n, at, country) for n in targets):
            step = next((s for s in left if set(named(s["body"], "div")) & set(at) and named(s["body"], "orig") == named(token["body"], "orig")), None)
            if step is None:
                moved = False
                break
            left.remove(step)
            at, moved = named(step["body"], "dest"), True
        if moved:
            explained.append(token)
    return explained


def show(number, mask):
    text = clean(number, 60)
    return text[:-4][:4] + "..." + text[-2:] if mask and len(re.sub(r"\D", "", text)) >= 7 else text
