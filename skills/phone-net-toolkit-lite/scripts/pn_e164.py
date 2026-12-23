"""Tidy phone numbers to E.164 form. Checks shape only, not any country's numbering plan."""
import argparse
import csv
import io
import re

from pn_common import emit, fail, read_text


def to_e164(raw, country, trunk="0", intl="00"):
    """(number or '', note). country is the calling code, digits only."""
    text = re.sub(r"\(0\)", "", raw.strip()) if raw.strip().startswith(("+", intl)) else raw.strip()
    if re.search(r"[^\d+\s().\-/]", text) or "+" in text[1:]:
        return "", "check: has letters, an extension or other symbols"
    digits = re.sub(r"\D", "", text)
    if not digits:
        return "", "check: no digits"
    if text.startswith("+"):
        number, note = digits, "already international"
    elif digits.startswith(intl):
        number, note = digits[len(intl):], "international prefix %s removed" % intl
    elif trunk and digits.startswith(trunk):
        number, note = country + digits[len(trunk):], "national, trunk prefix %s replaced" % trunk
    elif not trunk and len(digits) >= 10:
        if digits.startswith(country) and len(digits) > 10:
            number, note = digits, "read as already starting with country code"
        else:
            number, note = country + digits, "national, country code added"
    else:
        return "", "check: no + or prefix, so it cannot be told apart from a local or short number"
    if not 8 <= len(number) <= 15 or number.startswith("0"):
        return "", "check: %d digits is not a valid E.164 length or start" % len(number)
    return "+" + number, note


def table(lines, country, trunk="0", intl="00"):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["input", "e164", "note"])
    for line in lines:
        if line.strip():
            value = line.strip()
            # A leading = or @ would run as a formula in a spreadsheet.
            writer.writerow(["'" + value if value[0] in "=@" else value] + list(to_e164(value, country, trunk, intl)))
    return out.getvalue()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("numbers", nargs="*")
    ap.add_argument("--file", help="one number per line")
    ap.add_argument("--country", required=True, help="default calling code, for example 44 or 1")
    ap.add_argument("--trunk-prefix", help="national prefix to drop (default 0; empty for country code 1)")
    ap.add_argument("--intl-prefix", help="default 00; 011 for country code 1")
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    country = args.country.lstrip("+")
    if not country.isdigit() or not 1 <= len(country) <= 3:
        fail("--country must be a calling code of 1 to 3 digits")
    nanp = country == "1"
    trunk = args.trunk_prefix if args.trunk_prefix is not None else ("" if nanp else "0")
    intl = args.intl_prefix or ("011" if nanp else "00")
    lines = list(args.numbers) + (read_text(args.file).splitlines() if args.file else [])
    if not lines:
        fail("give numbers or --file")
    emit(table(lines, country, trunk, intl), args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
