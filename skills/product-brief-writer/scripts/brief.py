#!/usr/bin/env python3
"""Sort rough notes into a one-page brief and list what they do not answer. Invents nothing."""
import argparse
import re
import sys

# heading, question to ask when empty, words that place a line there (first match wins)
SECTIONS = [
    ("Out of scope", "What is deliberately left out?", r"out of scope|not doing|won'?t|later|not in (v1|the first)|exclud"),
    ("Risks", "What could go wrong?", r"risk|worr|might|may not|depend|blocker|concern|unknown"),
    ("Success measures", "How will you know it worked? Give a number and a date.", r"success|measure|metric|goal|target|kpi|\d+ ?%|retention|sign-?ups|revenue"),
    ("Users", "Who is it for?", r"\buser|customer|audience|persona|for (people|teams|owners)|who\b"),
    ("Problem", "What problem does it solve, and how do people cope today?", r"problem|pain|struggl|today|currently|can'?t|hard to|annoy|waste"),
    ("Scope", "What is in the first version?", r"build|feature|add|support|include|mvp|v1|first version|should|must|allow|lets?\b"),
    ("Timing and cost", "By when, with what budget and people?", r"deadline|launch|budget|cost|week|month|quarter|\$|£|€"),
]
ORDER = ["Problem", "Users", "Scope", "Out of scope", "Success measures", "Risks", "Timing and cost"]


def sort_notes(text):
    out, other, current = {name: [] for name in ORDER}, [], None
    for raw in text.splitlines():
        line = re.sub(r"^\s*([-*+]|\d+[.)])\s+", "", raw).strip()
        if not line:
            current = None
            continue
        head = line.lstrip("#").strip().rstrip(":")
        named = next((n for n in ORDER if head.lower() == n.lower()), None)
        if named:
            current = named
            continue
        hit = current or next((n for n, _, rx in SECTIONS if re.search(rx, line, re.I)), None)
        (out[hit] if hit else other).append(line)
    return out, other


def render(out, other):
    ask = {n: q for n, q, _ in SECTIONS}
    page = ["# Product brief (draft)"]
    for name in ORDER:
        page += ["", "## " + name] + (["- " + x for x in out[name]] or ["_Not in the notes._"])
    open_q = [ask[n] for n in ORDER if not out[n]]
    open_q += ["Is this decided? " + x for n in ORDER for x in out[n] if "?" in x or re.search(r"\b(tbd|maybe|not sure)\b", x, re.I)]
    if out["Success measures"] and not any(re.search(r"\d", x) for x in out["Success measures"]):
        open_q.append("What number would count as success?")
    page += ["", "## Questions the notes do not answer"] + (["- " + q for q in open_q] or ["None found by the script."])
    if other:
        page += ["", "## Notes not placed"] + ["- " + x for x in other]
    return "\n".join(page)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("notes")
    a = p.parse_args(argv)
    try:
        with open(a.notes, encoding="utf-8", errors="replace") as h:
            text = h.read()
    except OSError as e:
        # A missing path or a folder is bad input: one line and exit 2, not a traceback (#37).
        print("Could not read the notes: %s" % (e.strerror or e.__class__.__name__), file=sys.stderr)
        return 2
    out, other = sort_notes(text)
    if not other and not any(out.values()):
        print("The notes are empty. No brief written.")
        return 2
    print(render(out, other))
    return 0


if __name__ == "__main__":
    sys.exit(main())
