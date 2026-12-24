import importlib.util
import io
import pathlib
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("clean_trace", ROOT / "skills/sip-trace-cleaner/scripts/clean_trace.py")
ct = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ct)

SECRETS = ["447700900123", "07700900456", "Jane Secretson", "acme-corp", "10.20.30.40", "10.20.30.41",
           "fd00:1234::9", "zzcallidzz", "hunter2digest", "X-Acme-Account", "778899", "bob.private", "sekrit"]
LOG = """2026-01-05 09:14:02.101 pbx acme-corp: call from Jane Secretson 447700900123
2026-01-05 09:14:02.102 INVITE sip:07700900456@pbx.acme-corp.test;user=phone SIP/2.0
Via: SIP/2.0/UDP 10.20.30.40:5060;branch=z9hG4bKsekrit;received=10.20.30.41
f: "Jane Secretson" <sip:+447700900123@acme-corp.test>;tag=sekrit1
To: <sip:07700900456@pbx.acme-corp.test>
Contact: <sip:bob.private@[fd00:1234::9]:5060;transport=tcp>
i: zzcallidzz@10.20.30.40
CSeq: 1 INVITE
P-Asserted-Identity: <tel:+447700900123>, "Jane Secretson" <sip:778899@acme-corp.test>
Authorization: Digest username="bob.private", response="hunter2digest"
X-Acme-Account: 778899
Subject: about Jane Secretson
 and account 778899
Content-Type: application/sdp

v=0
o=jane 778899 1 IN IP4 10.20.30.40
s=Jane Secretson
c=IN IP4 10.20.30.40
t=0 0
m=audio 4000 RTP/AVP 0 8 101
a=rtpmap:0 PCMU/8000
a=rtpmap:101 telephone-event/8000
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:sekrit
a=candidate:1 1 UDP 1 10.20.30.41 4000 typ host

SIP/2.0 488 Jane Secretson says no
Call-ID: zzcallidzz@10.20.30.40
Call-Info: <http://acme-corp.test/778899>
"""


def run(data, name="in.log"):
    d = pathlib.Path(tempfile.mkdtemp())
    (d / name).write_bytes(data)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = ct.main([str(d / name), "-o", str(d / "out.log")])
    result = (d / "out.log").read_text() if (d / "out.log").exists() else None
    return code, result, out.getvalue() + err.getvalue()


class Cleaner(unittest.TestCase):
    def test_nothing_original_survives_in_output_or_report(self):
        for data in (LOG, LOG.replace("\n", "\r\n")):
            code, out, report = run(data.encode())
            self.assertEqual(code, 0, report)
            for s in SECRETS:
                self.assertNotIn(s.lower(), out.lower(), s)
                self.assertNotIn(s.lower(), report.lower(), s)

    def test_call_flow_and_consistency_kept(self):
        _, out, report = run(LOG.encode())
        self.assertIn("INVITE sip:+999000000", out)
        self.assertIn("SIP/2.0 488 Not Acceptable Here", out)
        self.assertEqual(out.count("Call-ID: call1@example.com"), 2)
        self.assertIn("m=audio 4000 RTP/AVP 0 8 101", out)
        self.assertIn("# time 09:14:02.101", out)
        self.assertIn("read it yourself", report.lower())

    def test_captures_and_non_sip_are_refused(self):
        for data in (b"\xd4\xc3\xb2\xa1" + b"x" * 20, b"nothing to see 447700900123\n"):
            code, out, _ = run(data)
            self.assertEqual((code, out), (2, None))

    def test_leak_guard_stops_output(self):
        f = ct.Fakes()
        f.user("447700900123")
        self.assertEqual(ct.leaks("seen 447700900123 here", f)["phone number"], 1)

    def test_unknown_values_are_dropped_not_kept(self):
        f = ct.Fakes()
        for line in ("a=rtpmap:96 AcmeSecret/8000", "a=fmtp:96 user=jane", "k=clear:pw", "i=Jane"):
            self.assertIsNone(ct.sdp_line(line, f), line)
        self.assertIsNone(ct.identity("garbage 447700900123", f))


if __name__ == "__main__":
    unittest.main()
