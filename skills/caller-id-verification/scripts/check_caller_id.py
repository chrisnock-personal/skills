#!/usr/bin/env python3
"""Check the caller ID signatures (STIR/SHAKEN) of phone calls, offline.

Reads a packet capture, a SIP log, or a pasted Identity header. Nothing is
downloaded: the certificate is given as a file. Standard library only.

Exit codes: 0 all fine, 1 something needs work, 2 wrong use, 3 something could not be checked.
"""
import argparse
import calendar
import json
import os
import re
import sys
import time

import passport
from es256 import CannotCheck, clean, read_file
from sip_input import read_calls

MARKS = {"ok": "OK", "info": "note", "warn": "WARNING", "fail": "FAIL", "unknown": "NOT CHECKED"}
ANSWERS = {
    428: "the far end wants a signed caller ID and got none",
    436: "the far end could not fetch the certificate from the address in the token",
    437: "the far end does not accept the certificate",
    438: "the far end says the signature or the token is not valid",
}
VERSTAT = {
    "tn-validation-passed": ("ok", "The provider that delivered the call says the signature passed its check."),
    "tn-validation-failed": ("fail", "The provider that delivered the call says the signature failed its check."),
    "no-tn-validation": ("warn", "The provider that delivered the call says there was no signature it could check."),
}


def call_time(text):
    if re.fullmatch(r"\d{9,11}(\.\d+)?", text):
        return float(text)
    found = re.fullmatch(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:Z|([+-])(\d\d):?(\d\d))", text)
    try:
        if found:
            stamp = calendar.timegm(time.strptime(" ".join(found.group(1, 2)), "%Y-%m-%d %H:%M:%S"))
            shift = (int(found.group(4)) * 3600 + int(found.group(5)) * 60) * (1 if found.group(3) == "+" else -1) if found.group(3) else 0
            return stamp - shift
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("use 2026-01-31T14:05:00Z, or with an offset such as +01:00, or seconds since 1970")


def country(text):
    if not re.fullmatch(r"\+?[1-9]\d{0,2}", text):
        raise argparse.ArgumentTypeError("use a country code such as 44 or 1")
    return text.lstrip("+")


def seconds(text):
    if not text.isdigit() or not 0 < int(text) <= 3600:
        raise argparse.ArgumentTypeError("use 1 to 3600 seconds")
    return int(text)


def cert_file(text):
    """FILE, or ADDRESS=FILE to tie a certificate to one address in the tokens."""
    address, equals, path = text.rpartition("=")
    return (address, path) if equals and address.lower().startswith("http") else (None, text)


def judge(call, files, trusted, args):
    when, source = (args.time, "time you gave") if args.time is not None else (call["time"], "time of the capture")
    if when is None:
        when, source = call["date"], "Date header, which the sender wrote"
    general, tokens = [], []
    if call["verstat"]:
        general.append(VERSTAT.get(call["verstat"].lower(), ("info", "Unknown result from the provider: %s." % clean(call["verstat"], 40))))
    for code, phrase in dict.fromkeys(call["answers"]):
        if code in ANSWERS:
            general.append(("fail", "Refused with %d: %s." % (code, ANSWERS[code])))
        elif code == 403 and "stale" in phrase.lower():
            general.append(("fail", "Refused with 403 Stale Date: the far end says the token is too old."))
    values = [v for line in call["identity"] for v in passport.split_header(line)]
    for value in values:
        try:
            tokens.append(passport.decode(value))
        except passport.Damaged as exc:
            tokens.append({"damaged": str(exc)})
    good = [t for t in tokens if "damaged" not in t]
    explained = passport.forwarding(good, call, args.country)
    results = []
    for token in tokens:
        if "damaged" in token:
            results.append({"title": "Identity header", "findings": [("fail", "This Identity header is not usable: %s." % token["damaged"])], "token": None})
            continue
        found = passport.form_findings(token)
        if token["ppt"] not in passport.KINDS:
            found.append(("info", "This type is not known here. Systems that do not know a type must ignore it."))
        found += passport.level_finding(token)
        found += passport.time_findings(token, when, source, args.max_age)
        if not token["short"]:
            found += passport.number_findings(token, call, args.country, token in explained)
        signature, cert = passport.certificate_findings(token, files, trusted, when)
        results.append({"title": passport.KINDS.get(token["ppt"], "type " + clean(token["ppt"], 30)), "findings": found + signature, "token": token, "cert": cert})
    if call["sip"] and call["date"] and good:
        made = good[0]["body"].get("iat")
        if type(made) is int and abs(made - call["date"]) > 60:
            general.append(("warn", "The Date header and the signed time differ by %d seconds. Some systems refuse that." % abs(made - call["date"])))
    elif call["sip"] and good and not call["cut"]:
        general.append(("warn", "The call has no usable Date header. The signer has to send one, and some systems fail the check without it."))
    return general, results


def verdict(call, general, results, notes):
    """What the evidence says about a "spam" label, in one or two sentences."""
    levels = [f[0] for f in general] + [f[0] for r in results for f in r["findings"]]
    main = [r for r in results if r["token"] and r["token"]["ppt"] == "shaken"]
    level = next((r["token"]["body"].get("attest") for r in main), None)
    if not results:
        if call["verstat"]:
            return {"tn-validation-passed": "The signature was good on arrival. A spam label has another cause, usually the number's reputation.",
                    "tn-validation-failed": "The caller ID failed its check on the way. That can lead to a spam label or a block. The provider that signed the call has to look at it.",
                    }.get(call["verstat"].lower(), "The call arrived without a signature that could be checked. Phones then show it as unverified, which makes a spam label more likely.")
        if notes:
            return "Could not check: part of the input is missing or unreadable, so it cannot be said whether this call was signed. See About the input."
        return "There is no signature at this point of the call. Between a phone system and its own provider that is normal, because the provider signs later. If this was captured where the call arrives, the call was not signed or the signature was lost on the way (often a non-IP or older link), and that makes a spam label more likely."
    if "fail" in levels:
        return "The caller ID signature has a fault, so the far end can treat the call as unverified or refuse it. That can lead to a spam label. The faults are marked FAIL below."
    if not main:
        return "None of the signatures here is the normal caller ID signature (SHAKEN), so the call can arrive as unverified."
    if level == "C":
        return "The call is signed at the weakest level (C). That can add to a spam label. The provider that first takes your call has to sign it, at level A if you may use the number."
    if level == "B":
        return "The call is signed at level B: your provider does not confirm that you may use this number. That can add to a spam label. Show the provider that the number is yours and ask for level A."
    if "warn" in levels:
        return "The level is good (A), but some systems may not accept this signature. See the warnings below."
    if "unknown" in levels:
        return "Nothing wrong was found, but not everything could be checked, so the signature is not proven good. See NOT CHECKED below."
    return "The signature is good and at the best level (A). Signing is not the reason for a spam label. Look at the number's reputation: complaints, many short calls, or an old listing with the analytics companies the mobile networks use."


def tell(calls, notes, args):
    lines = ["# Caller ID signature check", ""]
    for number, (call, general, results) in enumerate(calls, 1):
        lines += ["## Call %d" % number if call["sip"] else "## Pasted header", ""]
        if call["sip"]:
            lines += ["From %s to %s%s" % (passport.show(call["from"] or "unknown", args.mask), passport.show(call["to"] or "unknown", args.mask),
                                           ", " + passport.day(call["time"]) if call["time"] else ""), ""]
        lines += ["**%s**" % verdict(call, general, results, notes), ""]
        lines += ["- %s: %s" % (MARKS[level], text) for level, text in general] + ([""] if general else [])
        for result in results:
            token = result["token"]
            lines += ["### " + result["title"][:1].upper() + result["title"][1:], ""]
            if token and not token["short"]:
                body = token["body"]
                for label, key in (("Signed caller", "orig"), ("Signed called number", "dest"), ("Forwarded by", "div")):
                    if passport.named(body, key):
                        lines.append("- %s: %s" % (label, ", ".join(passport.show(n, args.mask) for n in passport.named(body, key)[:5])))
                name = body.get("rcd", {}).get("nam") if isinstance(body.get("rcd"), dict) else None
                if isinstance(name, str):
                    lines.append("- Name to show: %s" % clean(name, 60))
            if token and token["url"]:
                lines.append("- Certificate address: `%s`" % clean(token["url"], 200))
            lines += ["- %s: %s" % (MARKS[level], text) for level, text in result["findings"]] + [""]
    if notes:
        lines += ["## About the input", ""] + ["- NOT CHECKED: " + n for n in notes] + [""]
    lines += ["Not checked by this script: whether a certificate was withdrawn, whether the provider really owns the number, and how the phone network rates the number."]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check the caller ID signatures (STIR/SHAKEN) of phone calls, offline.")
    parser.add_argument("input", help="packet capture (pcap, pcapng), SIP log or text file, or - to paste")
    parser.add_argument("--cert", action="append", default=[], type=cert_file, metavar="FILE", help="certificate from the address in the token; or ADDRESS=FILE when there are several")
    parser.add_argument("--ca", action="append", default=[], metavar="FILE", help="certificates of the approved authorities")
    parser.add_argument("--time", type=call_time, help="time of the call, such as 2026-01-31T14:05:00Z (a capture has its own)")
    parser.add_argument("--country", type=country, help="country code for numbers written without one, such as 44")
    parser.add_argument("--max-age", type=seconds, default=60, help="how old a token may be, in seconds (default 60)")
    parser.add_argument("--mask", action="store_true", help="hide the middle of phone numbers in the report")
    parser.add_argument("--json", action="store_true", help="write JSON instead of text")
    parser.add_argument("-o", "--output", help="write the report to a new file")
    args = parser.parse_args(argv)
    if args.output and os.path.exists(args.output):
        parser.error("the output file already exists")
    try:
        files = [(address, read_file(path)) for address, path in args.cert]
        trusted = [c for path in args.ca for c in read_file(path)]
        if args.input == "-":
            raw = sys.stdin.buffer.read()
        else:
            with open(args.input, "rb") as handle:
                raw = handle.read()
        calls, notes = read_calls(raw)
        if not calls:
            raise CannotCheck(" ".join(["no call and no Identity header was found."] + notes))
    except (CannotCheck, OSError) as exc:
        print("Could not check: %s" % (exc if isinstance(exc, CannotCheck) else "cannot read the input: %s" % (exc.strerror or "error")), file=sys.stderr)
        return 3
    judged = [(call,) + judge(call, files, trusted, args) for call in calls]
    levels = {f[0] for _, general, results in judged for f in general + [f for r in results for f in r["findings"]]}
    unseen = "unknown" in levels or notes or any(not results and not call["verstat"] for call, _, results in judged)
    code = 1 if levels & {"fail", "warn"} else 3 if unseen else 0
    if args.json:
        text = json.dumps({"exit": code, "notes": notes, "calls": [{
            "from": passport.show(call["from"] or "", args.mask), "to": passport.show(call["to"] or "", args.mask), "time": call["time"],
            "verdict": verdict(call, general, results, notes), "findings": [{"level": a, "text": b} for a, b in general],
            "signatures": [{"type": r["title"], "certificate_address": clean((r["token"] or {}).get("url") or "", 200),
                            "findings": [{"level": a, "text": b} for a, b in r["findings"]]} for r in results],
        } for call, general, results in judged]}, indent=2) + "\n"
    else:
        text = tell(judged, notes, args)
    if args.output:
        with open(args.output, "x", encoding="utf-8") as handle:
            handle.write(text)
        print("Report written.")
    else:
        sys.stdout.write(text)
    return code


if __name__ == "__main__":
    sys.exit(main())
