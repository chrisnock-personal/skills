"""Summarise the SIP messages in a log: counts, and one line per call. Numbers are masked."""
import argparse
import collections

from pn_common import emit, fail, mask_number, mask_text, read_text
from pn_siplog import calls, final_status, parse


def summary(text, show=False):
    messages = parse(text)
    if not messages:
        return None
    number = (lambda v: v) if show else mask_number
    counts = collections.Counter(m.method or str(m.code) for m in messages)
    grouped = calls(messages)
    lines = ["SIP messages: %d, calls and other exchanges: %d" % (len(messages), len(grouped)),
             "By type: " + ", ".join("%s %d" % item for item in sorted(counts.items())), ""]
    for index, items in enumerate(grouped.values(), 1):
        first = items[0]
        kind = first.method or first.cseq[1]
        line = "%d. %s" % (index, kind)
        if kind == "INVITE":
            status = final_status(items)
            line += " %s -> %s: %s" % (number(first.user("from")) or "?", number(first.user("to")) or "?",
                                       ("answered" if status < 300 else "failed, %d" % status)
                                       if status else "no final answer in this log")
        else:
            codes = [m.code for m in items if m.code and m.code >= 200]
            line += ": %s" % (codes[-1] if codes else "no final answer in this log")
        reasons = {mask_text(r) for m in items for r in m.headers.get("reason", [])}
        if reasons:
            line += " (Reason: %s)" % "; ".join(sorted(reasons))
        lines.append(line)
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log")
    ap.add_argument("--show-numbers", action="store_true", help="do not mask phone numbers")
    ap.add_argument("--out", help="write to a new file instead of the screen")
    args = ap.parse_args(argv)
    report = summary(read_text(args.log), args.show_numbers)
    if report is None:
        fail("no SIP messages with a Call-ID found in %s" % args.log)
    emit(report, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
