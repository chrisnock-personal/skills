"""Read log lines and their times. A time is never guessed: a missing year or zone stops the run."""
import json
import re
from datetime import datetime, timedelta, timezone

MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_PRI = r"(?:<\d+>(?:1 )?)?"
ISO = re.compile(r"^" + _PRI + r"(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12} )?\[?"
                 r"(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:[.,](\d+))?"
                 r" ?(Z|[+-]\d\d(?::?\d\d)?)?\]?:? +(.*)$")
BSD = re.compile(r"^" + _PRI + r"(?:\d+: )?([*.])?\[?(" + "|".join(MONTHS) + r") +(\d\d?)(?: +(\d{4}))?"
                 r" +(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(?: +(UTC|GMT)(?=:))?\]?:? +(.*)$")
HOST = re.compile(r"^([A-Za-z][\w.-]*) +([\w./@()-]+(?:\[\d+\])?: .*)$")


class LogError(Exception):
    pass


def zone(name):
    """'UTC', '+01:00' or an area name such as Europe/London."""
    if name.upper() in ("Z", "UTC", "GMT"):
        return timezone.utc
    m = re.fullmatch(r"([+-])(\d\d)(?::?(\d\d))?", name)
    if m:
        delta = timedelta(hours=int(m[2]), minutes=int(m[3] or 0))
        return timezone(-delta if m[1] == "-" else delta)
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:
        raise LogError("unknown time zone: %s (use UTC, +01:00 or a name such as Europe/London)" % name)


class Line:
    def __init__(self, source, number, when, text, host="", flag="", unsure=False):
        self.source, self.number, self.when, self.text = source, number, when, text
        self.host, self.flag, self.unsure = host, flag, unsure

    @property
    def ref(self):
        return "%s:%d" % (self.source, self.number)


def _local(parts, fraction, tz, source):
    if tz is None:
        raise LogError("%s has times without a time zone: give --zone, or --file-zone %s=ZONE" % (source, source))
    try:
        naive = datetime(*parts, microsecond=int((fraction or "0")[:6].ljust(6, "0")))
    except ValueError:
        return None, False
    first = naive.replace(tzinfo=tz)
    # a repeated or skipped hour at a clock change has two possible readings
    return first, first.utcoffset() != naive.replace(tzinfo=tz, fold=1).utcoffset()


def read(text, source, tz=None, year=None):
    """(timed lines, number of non-blank lines without a readable time)."""
    lines, unread, last_month = [], 0, None
    for number, raw in enumerate(text.splitlines(), 1):
        raw = raw.lstrip("\ufeff").rstrip()
        if not raw:
            continue
        when, flag, unsure, host = None, "", False, ""
        if raw.startswith("{"):
            try:
                row = json.loads(raw)
                when = datetime.fromtimestamp(int(row["__REALTIME_TIMESTAMP"]) / 1e6, timezone.utc)
                host = str(row.get("_HOSTNAME", ""))
                unit = row.get("SYSLOG_IDENTIFIER") or row.get("_SYSTEMD_UNIT") or "journal"
                rest = "%s: %s" % (unit, row.get("MESSAGE", ""))
            except (ValueError, KeyError, TypeError, OverflowError, OSError):
                when = None
        elif ISO.match(raw):
            m = ISO.match(raw)
            stated = zone(m[8]) if m[8] else tz
            when, unsure = _local([int(m[i]) for i in range(1, 7)], m[7], stated, source)
            rest = m[9]
        elif BSD.match(raw):
            m = BSD.match(raw)
            month = MONTHS.index(m[2]) + 1
            if not m[4] and year is None:
                raise LogError("%s has times without a year: give --year (the year of its first line)" % source)
            if last_month == 12 and month == 1 and year is not None:
                year += 1
            last_month = month
            when, unsure = _local([int(m[4] or year), month, int(m[3]), int(m[5]), int(m[6]), int(m[7])],
                                  m[8], timezone.utc if m[9] else tz, source)
            flag, rest = m[1] or "", m[10]
        if when is None:
            unread += 1
            continue
        found = HOST.match(rest)
        if found and not host:
            host, rest = found[1], found[2]
        lines.append(Line(source, number, when, rest, host, flag, unsure))
    return lines, unread
