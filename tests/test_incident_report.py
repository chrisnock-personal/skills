import contextlib
import io
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "incident-report" / "scripts"))

import incident
import mask
import readlogs

SYSTEM = ("Mar  4 08:50:00 voicebox systemd[1]: Reloading asterisk.service\n"
          "Mar  4 09:30:00 voicebox systemd[1]: Started asterisk.service\n")
ASTERISK = ("[2026-03-04 09:12:05] ERROR[123] res_pjsip.c: Registration to sip:+442079460111@sip.example.com "
            "failed, password=Zq9examplepw\n"
            "[2026-03-04 09:13:05] ERROR[124] res_pjsip.c: Registration to sip:+442079460111@sip.example.com "
            "failed, password=Zq9examplepw\n"
            "[2026-03-04 09:40:00] NOTICE[125] res_pjsip.c: Endpoint 201 is now Reachable\n"
            "  a continuation line without a time\n")
FREESWITCH = "2026-03-04 09:12:30.123456 [ERR] sofia.c:2 Gateway carrier timed out 192.0.2.10\n"
CISCO = "000123: *Mar  4 09:12:01.000 UTC: %LINK-3-UPDOWN: Interface Gi0/1, changed state to down\n"
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def sources(share=True, given=None):
    out, unread = [], []
    for name, text in (("system.log", SYSTEM), ("asterisk.log", ASTERISK), ("fs.log", FREESWITCH),
                       ("router.log", CISCO)):
        lines, missed = readlogs.read(text, name, timezone.utc, 2026)
        out.append((name, lines))
        unread.append(missed)
    return incident.build(out, unread, given or {}, share=share, now=NOW)


class Reading(unittest.TestCase):
    def test_no_time_is_invented(self):
        with self.assertRaisesRegex(readlogs.LogError, "year"):
            readlogs.read(SYSTEM, "s", timezone.utc)
        with self.assertRaisesRegex(readlogs.LogError, "time zone"):
            readlogs.read(ASTERISK, "a")

    def test_mixed_zones_and_formats(self):
        lines = [readlogs.read(text, "x", readlogs.zone(z), 2026)[0][0] for text, z in (
            ("2026-03-04T10:00:00+0100 host app: error", "UTC"),
            ("<34>1 2026-03-04T09:00:00Z host app: error", "+05:00"),
            ("Mar  4 04:00:00 host kamailio[9]: ERROR: x", "-05:00"),
            ('{"__REALTIME_TIMESTAMP":"1772614800000000","MESSAGE":"error"}', "UTC"))]
        self.assertEqual({l.when.astimezone(timezone.utc).hour for l in lines}, {9})
        self.assertEqual(lines[2].host, "host")

    def test_year_rolls_over(self):
        lines = readlogs.read("Dec 31 23:59:00 h a: x\nJan  1 00:01:00 h a: y\n", "s", timezone.utc, 2026)[0]
        self.assertEqual([l.when.year for l in lines], [2026, 2027])


class Report(unittest.TestCase):
    def test_timeline_evidence_and_unknowns(self):
        out = sources()
        self.assertIn("- Started: not known", out)
        self.assertIn("Earliest fault line in these logs: 2026-03-04 09:12:01 +0000 [router.log:1]", out)
        self.assertLess(out.index("changed state to down"), out.index("Gateway carrier"))
        self.assertIn("(2 times, last 2026-03-04 09:13:05", out)
        self.assertIn("| recovery |", out)
        self.assertIn("A change was logged 1321 s before", out)
        self.assertIn("asterisk.log: 3 timed line(s) read, 1 without", out)
        self.assertIn("not synchronised", out)

    def test_shareable_hides_and_internal_keeps(self):
        out = sources()
        for secret in ("9460111", "Zq9example", "192.0.2.10", "sip.example.com", "voicebox"):
            self.assertNotIn(secret, out)
        inside = sources(share=False)
        self.assertIn("+442079460111", inside)
        self.assertNotIn("Zq9example", inside)

    def test_mask(self):
        for text in ("Authorization: Digest response=abc123def", "secret => hunter2xx",
                     'token "abcd efgh"', "https://bob:pa55word@host.example/x", "Bearer abcdefghijkl"):
            out = mask.mask(text, share=False)
            for bad in ("abc123", "hunter2", "abcd efgh", "pa55word", "abcdefghijkl"):
                self.assertNotIn(bad, out, text)
        self.assertEqual(mask.mask('"Jo Bloggs" <sip:201@10.0.0.1>'), '"[name]" <sip:[uri]>')

    def test_pin_inside_words_is_kept(self):
        for text in ("Stopping Asterisk PBX", "ping timed out to gateway", "mapping failed"):
            self.assertEqual(mask.mask(text), text)
            self.assertEqual(mask.mask(text, share=False), text)
        self.assertEqual(mask.mask("pin=1234", share=False), "pin=[hidden]")
        self.assertEqual(mask.mask("PIN 4321 is wrong", share=False), "PIN [hidden] is wrong")

    def test_clock_problems(self):
        lines = readlogs.read("2026-03-04 10:00:00 a error\n2026-03-04 08:00:00 b error\n", "a", timezone.utc)[0]
        other = readlogs.read("2027-03-04 10:00:00 c error\n", "b", timezone.utc)[0]
        notes = " ".join(incident.clock_checks([("a", lines), ("b", other)], timezone.utc, NOW))
        for words in ("backwards", "future", "do not overlap"):
            self.assertIn(words, notes)


class CommandLine(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = incident.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "acme-pbx.log")
            with open(log, "w") as fh:
                fh.write(ASTERISK)
            report = os.path.join(tmp, "r.md")
            self.assertEqual(self.run_cli(log)[0], 2)
            code, out, _ = self.run_cli(log, "--zone", "UTC", "--started", "2026-03-04 09:10")
            self.assertEqual(code, 0)
            self.assertNotIn("acme", out)
            self.assertIn("[log-1:1]", out)
            self.assertIn("given by the author", out)

            self.assertEqual(self.run_cli(log, "--zone", "UTC", "--out", report)[0], 0)
            self.assertEqual(self.run_cli(log, "--zone", "UTC", "--out", report)[0], 2)
            with open(log) as fh:
                self.assertEqual(fh.read(), ASTERISK)

    def test_dated_file_name_is_not_mangled(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "pbx-2026-03-04.log")
            with open(log, "w") as fh:
                fh.write(ASTERISK)
            code, out, _ = self.run_cli(log, "--zone", "UTC", "--started", "2026-03-04 09:10")
            self.assertEqual(code, 0)
            self.assertNotIn("pbx-", out)
            self.assertIn("[log-1:1]", out)


if __name__ == "__main__":
    unittest.main()
