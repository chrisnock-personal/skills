"""Offline tests for skills/phone-net-toolkit-lite. All values are made up."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LITE = ROOT / "skills" / "phone-net-toolkit-lite" / "scripts"
DATA = Path(__file__).resolve().parent / "fixtures" / "phone-net-toolkit"
sys.path.insert(0, str(LITE))

import pn_common
import pn_e164
import pn_sdp
import pn_siplog
import pn_subnet
import pn_summary


def load(name):
    return (DATA / name).read_text()


class SipLogs(unittest.TestCase):
    def test_four_log_styles_are_read(self):
        for name, count in [("asterisk-good.log", 5), ("freeswitch-488.log", 3), ("cisco-noack.log", 5),
                            ("sngrep-noanswer.txt", 4)]:
            self.assertEqual(len(pn_siplog.parse(load(name))), count, name)

    def test_summary_masks_numbers(self):
        out = pn_summary.summary(load("asterisk-good.log"))
        self.assertIn("***11 -> ***22: answered", out)
        self.assertNotIn("9460111", out)
        self.assertIn("+442079460111", pn_summary.summary(load("asterisk-good.log"), show=True))

    def test_not_sip(self):
        self.assertIsNone(pn_summary.summary(load("not-sip.log")))


class Masking(unittest.TestCase):
    def test_numbers_written_with_separators(self):
        for number in ["+44 20 7946 0000", "+44 (0)20 7946 0000", "(020) 7946.0000", "020-7946-0000",
                       "+442079460000."]:
            out = pn_common.mask_text("No route to " + number)
            self.assertNotIn("7946", out, number)
            self.assertIn("***00", out, number)
        self.assertNotIn("7946", pn_common.mask_text("call_02079460000.log"))
        self.assertEqual(pn_common.mask_text("Q.850;cause=102"), "Q.850;cause=102")


class Sdp(unittest.TestCase):
    def test_bare_sdp_hold_and_keys(self):
        out = pn_sdp.report("v=0\nc=IN IP4 192.0.2.1\nm=audio 9000 RTP/SAVP 0\n"
                            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:madeUpKey\na=sendonly\n")
        self.assertIn("on hold", out)
        self.assertNotIn("madeUpKey", out)
        self.assertNotIn("private media", out)

    def test_no_media(self):
        self.assertIsNone(pn_sdp.report("v=0\nhello\n"))


class Numbers(unittest.TestCase):
    def test_good(self):
        for raw in ["020 7946 0111", "+44 (0)20 7946 0111", "0044-20-7946-0111"]:
            self.assertEqual(pn_e164.to_e164(raw, "44")[0], "+442079460111")
        self.assertEqual(pn_e164.to_e164("(202) 555-0100", "1", "", "011")[0], "+12025550100")

    def test_bad(self):
        for raw in ["1234", "call me", "555 ext 2", "+1", "+" + "9" * 16]:
            self.assertEqual(pn_e164.to_e164(raw, "44")[0], "", raw)
        self.assertIn("'=1+1", pn_e164.table(["=1+1"], "44"))


class Subnet(unittest.TestCase):
    def test_good(self):
        out = pn_subnet.describe("192.0.2.10 255.255.255.224", ["192.0.2.40"])
        self.assertIn("192.0.2.1 - 192.0.2.30 (30)", out)
        self.assertIn("NOT inside", out)
        self.assertIn("(2)", pn_subnet.describe("192.0.2.0/31"))
        self.assertIn("2001:db8::", pn_subnet.describe("2001:db8::1/64"))

    def test_bad(self):
        with self.assertRaises(SystemExit):
            pn_subnet.describe("192.0.2.300/24")


class Writing(unittest.TestCase):
    def test_never_overwrites(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "out.txt")
            pn_common.emit("first\n", path)
            with self.assertRaises(SystemExit):
                pn_common.emit("second\n", path)
            self.assertEqual(Path(path).read_text(), "first\n")


if __name__ == "__main__":
    unittest.main()
