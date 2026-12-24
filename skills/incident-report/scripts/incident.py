"""Merge outage logs into one timeline and a blameless incident report draft. Reads files only."""
import argparse
import os
import re
import sys
from datetime import datetime, timedelta, timezone

from mask import hide_key_blocks, mask
from readlogs import LogError, read, zone

MAX_INPUT = 50 * 1024 * 1024
RECOVERY = re.compile(r"(?i)\b(recovered|restored|reachable|registered|back (up|online)|is now up|"
                      r"state to up|state UP)\b")
FAULT = re.compile(r"(?i)(\b(err(or)?|crit(ical)?|alert|emerg|fatal|warn(ing)?)\b|fail|unreachable|unregistered|"
                   r"timed? ?out|refused|denied|\bdown\b|\blost\b|out of memory|oom-kill|no space|segfault|"
                   r"congestion|\b503\b|%[\w-]+-[0-3]-)")
CHANGE = re.compile(r"(?i)\b(restart\w*|reload\w*|starting|started|stopping|stopped|upgraded|installed|"
                    r"reboot\w*|config(uration)? (changed|updated|loaded)|%SYS-5-CONFIG_I)")
CLOCK = re.compile(r"(?i)time has been changed|clock (was )?(stepped|changed|updated)|time stepped|"
                   r"system clock wrong")
SHOWN = 300


def kind(text):
    if RECOVERY.search(text) and not re.search(r"(?i)fail|error|\bnot\b", text):
        return "recovery"
    if FAULT.search(text):
        return "fault"
    return "change" if CHANGE.search(text) else ""


def stamp(when, out):
    return when.astimezone(out).strftime("%Y-%m-%d %H:%M:%S %z")


def clock_checks(sources, out, now):
    notes = []
    for name, lines in sources:
        flagged = [l for l in lines if l.flag]
        if flagged:
            notes.append("%s: the device marked %d time(s) as not synchronised (first at line %d)."
                         % (name, len(flagged), flagged[0].number))
        back = [b for a, b in zip(lines, lines[1:]) if (a.when - b.when).total_seconds() > 60]
        if back:
            notes.append("%s: time goes backwards %d time(s), first at line %d: a clock step, or logs joined out "
                         "of order." % (name, len(back), back[0].number))
        for l in [l for l in lines if CLOCK.search(l.text)][:3]:
            notes.append("%s: the log reports a clock change at %s (line %d)." % (name, stamp(l.when, out), l.number))
        ahead = [l for l in lines if l.when > now + timedelta(minutes=5)]
        if ahead:
            notes.append("%s: %d time(s) are in the future (first at line %d): wrong clock, year or zone."
                         % (name, len(ahead), ahead[0].number))
        if any(l.unsure for l in lines):
            notes.append("%s: some times fall in a clock-change hour and could be an hour out." % name)
    spans = [(n, min(l.when for l in ls), max(l.when for l in ls)) for n, ls in sources if ls]
    for i, (a, start, end) in enumerate(spans):
        for b, other_start, other_end in spans[i + 1:]:
            if end < other_start or other_end < start:
                notes.append("%s and %s cover times that do not overlap: check their zones, year and clocks, "
                             "or that both include the outage." % (a, b))
    return notes


def build(sources, unread, given, out=timezone.utc, share=True, since=None, until=None, now=None):
    """sources: [(name, lines)]; given: {'Started': datetime or None, ...}."""
    now = now or datetime.now(timezone.utc)
    hosts = sorted({l.host for _, ls in sources for l in ls if l.host}, key=lambda h: (-len(h), h))
    clean = lambda text: mask(text, share, hosts)
    events = sorted(((l.when, i, l.number, kind(l.text), l) for i, (_, ls) in enumerate(sources) for l in ls
                     if (since is None or l.when >= since) and (until is None or l.when <= until)),
                    key=lambda e: e[:3])
    groups = {}
    for when, _, _, what, line in events:
        if not what:
            continue
        text = clean(line.text)
        key = (line.source, what, re.sub(r"\d+", "#", text))
        if key in groups:
            groups[key][1], groups[key][2] = when, groups[key][2] + 1
        else:
            groups[key] = [when, when, 1, what, line, text]
    rows = list(groups.values())
    faults = [r for r in rows if r[3] == "fault"]
    out_rows = ["# Incident report (draft)", "",
                "Blameless: this describes systems and events, not who is at fault.", "", "## Times", ""]
    for label in ("Started", "Noticed", "Fixed"):
        value = given.get(label)
        out_rows.append("- %s: %s" % (label, stamp(value, out) + " (given by the author, not read from logs)"
                                      if value else "not known"))
    if faults:
        out_rows.append("- Earliest fault line in these logs: %s [%s]. This is not proof of when it started."
                        % (stamp(faults[0][0], out), clean(faults[0][4].ref)))
    out_rows += ["", "## Timeline (evidence: quoted from the logs)", ""]
    for first, last, count, what, line, text in rows[:SHOWN]:
        more = " (%d times, last %s)" % (count, stamp(last, out)) if count > 1 else ""
        out_rows.append("- %s | %s | %s%s [%s]" % (stamp(first, out), what, text[:300], more, clean(line.ref)))
    if not rows:
        out_rows.append("No line looked like a fault, recovery or change. Read the logs; this does not mean all was well.")
    if len(rows) > SHOWN:
        out_rows.append("- %d later entries are not shown: narrow with --since and --until." % (len(rows) - SHOWN))
    out_rows += ["", "## Possible leads (guesswork, not causes)", ""]
    leads = [r for r in rows if r[3] == "change" and faults
             and timedelta(0) <= faults[0][0] - r[0] <= timedelta(hours=1)]
    out_rows += ["- A change was logged %d s before the earliest fault line: %s [%s]. Timing alone does not show "
                 "it caused anything." % ((faults[0][0] - r[0]).total_seconds(), r[5][:200], clean(r[4].ref))
                 for r in leads[:10]] or ["None found by timing. The cause is not known from these logs."]
    out_rows += ["", "## Clocks", ""]
    out_rows += ["- " + clean_name for clean_name in clock_checks(sources, out, now)] or \
        ["- No clock problem detected. A clock that is steadily wrong cannot be seen from its own log."]
    out_rows += ["", "## What this report does not cover", ""]
    for (name, lines), missed in zip(sources, unread):
        out_rows.append("- %s: %d timed line(s) read, %d without a readable time left out."
                        % (name, len(lines), missed))
    out_rows += ["- Anything not logged in these files.", "",
                 "## Cause and contributing factors", "", "To be agreed by people who know the system.", "",
                 "## Impact", "", "To be filled in.", "",
                 "## Next actions", "", "| Action | Owner | By |", "|---|---|---|", "| | | |", ""]
    return "\n".join(out_rows)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("logs", nargs="+")
    ap.add_argument("--zone", help="zone for times that state none: UTC, +01:00 or Europe/London")
    ap.add_argument("--file-zone", action="append", default=[], metavar="FILE=ZONE")
    ap.add_argument("--year", type=int, help="year of the first line, for logs that state none")
    ap.add_argument("--out-zone", default="UTC", help="zone for the report (default UTC)")
    for name in ("started", "noticed", "fixed", "since", "until"):
        ap.add_argument("--" + name, help="YYYY-MM-DD HH:MM[:SS][+01:00]")
    ap.add_argument("--internal", action="store_true",
                    help="keep numbers, addresses and machine names (secrets stay hidden)")
    ap.add_argument("--out", help="new file for the report; never overwrites")
    a = ap.parse_args(argv)
    try:
        default = zone(a.zone) if a.zone else None
        per_file = dict(item.rsplit("=", 1) for item in a.file_zone)
        names = [os.path.basename(p) for p in a.logs]
        if len(set(names)) != len(names):
            names = list(a.logs)
        unknown = set(per_file) - set(names)
        if unknown:
            raise LogError("--file-zone names a file that was not given: %s" % ", ".join(sorted(unknown)))

        def moment(text):
            if not text:
                return None
            value = datetime.fromisoformat(re.sub(r"Z$", "+00:00", text))
            if value.tzinfo:
                return value
            if default is None:
                raise LogError("give --zone, or an offset such as +01:00, for the times you type")
            return value.replace(tzinfo=default)

        sources, unread = [], []
        # Share mode names the files log-1, log-2 ... before any masking, so a dated file name is not read as a date.
        shown_names = names if a.internal else ["log-%d" % (index + 1) for index in range(len(names))]
        for path, name, shown in zip(a.logs, names, shown_names):
            if os.path.getsize(path) > MAX_INPUT:
                raise LogError("%s is over 50 MB: cut it to the outage first" % name)
            with open(path, errors="replace") as fh:
                # Key blocks are hidden before the lines are split, so a block across lines is caught whole.
                text = hide_key_blocks(fh.read())
            tz = zone(per_file[name]) if name in per_file else default
            lines, missed = read(text, shown, tz, a.year)
            if not lines:
                raise LogError("%s: no line with a readable time" % name)
            sources.append((shown, lines))
            unread.append(missed)
        report = build(sources, unread, {n.title(): moment(getattr(a, n)) for n in ("started", "noticed", "fixed")},
                       zone(a.out_zone), not a.internal, moment(a.since), moment(a.until))
        if a.out:
            with open(a.out, "x") as fh:
                fh.write(report)
            print("written: %s" % a.out)
        else:
            sys.stdout.write(report)
    except (LogError, ValueError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2
    except OSError as exc:
        sys.stderr.write("error: %s: %s\n" % (exc.filename, exc.strerror))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
