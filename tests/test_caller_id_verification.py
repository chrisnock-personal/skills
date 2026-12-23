"""caller-id-verification: published tokens, tokens made here with openssl, SIP logs and captures."""
import base64
import contextlib
import io
import json
import pathlib
import re
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "skills" / "caller-id-verification" / "scripts"
sys.path[:0] = [str(SCRIPTS), str(ROOT / "tests")]
import check_caller_id as cli  # noqa: E402
import es256  # noqa: E402
import passport  # noqa: E402
import stir_maker as make  # noqa: E402

# Example tokens printed in RFC 8225 (appendix A key) and RFC 8946 (appendix A key), and in the libstirshaken manual.
RFC8225_KEY = "8HNbQd/TmvCKwPKHkMF9fScavGeH78YTU8qLS8I5HLHSSmlATLcslQMhNC/OhlWBYC626nIlo7XeebYS7Sb37g=="
LIBSTIRSHAKEN = ("eyJhbGciOiJFUzI1NiIsInBwdCI6InNoYWtlbiIsInR5cCI6InBhc3Nwb3J0IiwieDV1IjoiaHR0cHM6Ly9zaGFrZW4uc2lnbmFsd2lyZS5jbG91ZC9zcC5wZW0ifQ."
                 "eyJhdHRlc3QiOiJCIiwiZGVzdCI6eyJ0biI6WyIwMTI1NjcwMDgwMCJdfSwiaWF0IjoxNjE2NDQyNTIzLCJvcmlnIjp7InRuIjoiMDEyNTY1MDA2MDAifSwib3JpZ2lkIjoiZTMyZjQxODktY2I4Ni00NjBmLWJiOTItYmQzYWNiODlmMjljIn0."
                 "rN3n-2qjP9eVPMViBbK6sVUmN3tMRbI-8ffVs1M7J9KL0q0hMKtdZNBWj_TS5RkvakiDUoSErkDsahh2nRGD8Q;info=<https://shaken.signalwire.cloud/sp.pem>;alg=ES256;ppt=shaken")


def run(raw, *args):
    """(exit code, output, errors) of the script for this input."""
    out, err = io.StringIO(), io.StringIO()
    data = raw if isinstance(raw, bytes) else raw.encode()
    with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        path = pathlib.Path(folder, "in")
        path.write_bytes(data)
        try:
            code = cli.main([str(path)] + [str(a) for a in args])
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class Curve(unittest.TestCase):
    def test_published_token(self):
        raw = base64.b64decode(RFC8225_KEY)
        key = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        text = (ROOT / "tests" / "fixtures" / "caller-id" / "rfc8225.txt").read_text().strip()
        signed, _, sig = text.rpartition(".")
        sig = passport.unpack(sig)
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        self.assertTrue(es256.verify(key, signed.encode(), r, s))
        self.assertFalse(es256.verify(key, signed.encode() + b"x", r, s))
        for bad in ((0, s), (r, 0), (es256.N, s), (r, es256.N + s), (r + 1, s)):
            self.assertFalse(es256.verify(key, signed.encode(), *bad))
        self.assertFalse(es256.verify((key[0], key[1] ^ 1), signed.encode(), r, s))
        self.assertFalse(es256.verify((0, 0), signed.encode(), r, s))


class Numbers(unittest.TestCase):
    def test_how_numbers_are_compared(self):
        for number, signed, country, want in (
            ("+44 (0)20", "4420", None, False), ("+442079460001", "442079460001", None, True), ("02079460001", "442079460001", None, None),
            ("02079460001", "442079460001", "44", True), ("00442079460001", "442079460001", "44", True), ("2025550101", "12025550101", "1", True),
            ("12025550101", "12025550101", None, True), ("0112025550101", "2025550101", "1", True), ("02079460009", "442079460001", None, False),
            ("+442079460001", "+442079460001", None, True), ("1001", "442079461001", None, False), ("alice", "alice", None, True), ("Anonymous", "442079460001", None, False),
        ):
            with self.subTest(number=number, country=country):
                self.assertIs(passport.compare(number, [signed], country), want)


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.dir = pathlib.Path(cls.temp.name)
        make.cert(cls.dir, "root", ca=True, numbers=None)
        make.cert(cls.dir, "inter", "root", ca=True, numbers=None)
        make.cert(cls.dir, "sp", "inter")
        make.cert(cls.dir, "other", "root")
        cls.key, cls.root = cls.dir / "sp.key", cls.dir / "root.pem"
        cls.chain = cls.dir / "chain.pem"
        cls.chain.write_bytes((cls.dir / "sp.pem").read_bytes() + (cls.dir / "inter.pem").read_bytes())
        cls.full = ("--cert", cls.chain, "--ca", cls.root)
        cls.now = int(time.time())

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def signed(self, **changes):
        return make.header(make.token(self.key, **changes))

    def check(self, raw, code, *texts, args=None):
        got, out, err = run(raw, *(self.full if args is None else args))
        self.assertEqual(got, code, out + err)
        for text in texts:
            self.assertIn(text, out + err)
        return out

    # ---------- the good call ----------

    def test_good_call_is_fine(self):
        out = self.check(make.invite(self.signed()), 0, "Signing is not the reason for a spam label", "provider code 1234", "authority in the --ca file")
        self.assertNotIn("NOT CHECKED:", out)

    def test_never_fine_when_something_was_not_checked(self):
        call = make.invite(self.signed())
        self.check(call, 3, "no certificate was given", args=())
        self.check(call, 3, "Who issued the certificate (inter) was not checked", args=("--cert", self.chain))
        self.check(make.invite(self.signed(), dated=False), 1, "NOT CHECKED: Signed at", "has no usable Date header")
        self.check(self.signed(), 3, "caller number of the call is not known", args=self.full + ("--time", str(self.now)))

    def test_levels(self):
        self.check(make.invite(self.signed(attest="B")), 1, "WARNING: Level B", "ask for level A")
        self.check(make.invite(self.signed(attest="C")), 1, "WARNING: Level C", "weakest level (C)")
        for bad in ("D", None, ["A"], 1):
            self.check(make.invite(self.signed(attest=bad)), 1, "FAIL: The token has no valid level")

    # ---------- faults ----------

    def test_changed_token(self):
        good = make.token(self.key)
        head, body, sig = good.split(".")
        other = make.token(self.key, orig={"tn": "442079460009"}).split(".")[1]
        self.check(make.invite(make.header(".".join((head, other, sig)))), 1, "The signature does not fit", "The caller number in the call is not the one that was signed")
        for spot in (0, 20, 40, 60, 85):
            changed = sig[:spot] + ("A" if sig[spot] != "A" else "Q") + sig[spot + 1:]
            self.check(make.invite(make.header(".".join((head, body, changed)))), 1, "The signature does not fit")

    def test_wrong_certificate(self):
        self.check(make.invite(self.signed()), 1, "The signature does not fit", args=("--cert", self.dir / "other.pem", "--ca", self.root))

    def test_time(self):
        for shift, code, text in ((-61, 1, "FAIL: The token was 61 seconds old"), (61, 1, "dated 61 seconds after"), (-40, 0, "Some systems allow only 15"), (-3, 0, "is fresh"), (5, 0, "is fresh")):
            with self.subTest(shift=shift):
                self.check(make.invite(self.signed(iat=self.now + shift), when=self.now), code, text)
        self.check(make.invite(self.signed(iat=self.now - 100), when=self.now), 1, "Date header and the signed time differ", args=self.full + ("--max-age", "300"))
        for bad in (None, "123", True, 1.5):
            self.check(make.invite(self.signed(iat=bad)), 1, "no usable time (iat)")
        self.check(make.invite(self.signed(iat=10 ** 30)), 1, "A clock is wrong")

    def test_fields(self):
        for head, body, text in (
            ({"alg": "none"}, {}, "ES256"), ({"typ": "JWT"}, {}, "typ must be passport"), ({"x5u": None}, {}, "does not say where its certificate is"),
            ({"x5u": "https://evil.example.com/sp.pem"}, {}, "not the one inside the token"), ({"ppt": "div"}, {"div": {"tn": "44"}}, "is not the type inside"),
            ({}, {"origid": None}, "origination id"), ({}, {"origid": "1"}, "origination id"), ({}, {"orig": None}, "no usable caller number"),
            ({}, {"dest": {"tn": []}}, "no usable called number"), ({}, {"orig": {"tn": "02079460001"}}, "no country code"), ({}, {"orig": {"tn": "+442079460001"}}, "plus sign"),
            ({}, {"orig": {"tn": 442079460001}}, "no usable caller number"),
        ):
            with self.subTest(text=text):
                self.check(make.invite(make.header(make.token(self.key, head, body))), 1, text)

    def test_certificate_address(self):
        for url, text in (("http://cert.example.com/sp.pem", "not a normal https"), ("https://cert.example.com:9000/sp.pem", "unusual port"), ("https://cert.example.com/sp.pem?id=1", "unusual port")):
            self.check(make.invite(make.header(make.token(self.key, {"x5u": url}), url)), 1, text)
        self.check(make.invite(make.header(make.token(self.key, {"x5u": "https://cert.example.com:8443/sp.pem"}), "https://cert.example.com:8443/sp.pem")), 0)
        self.check(make.invite(make.token(self.key) + ";alg=ES256;ppt=shaken"), 1, "has no info part")

    def test_order_and_der_signature(self):
        loose = lambda data: json.dumps(data, sort_keys=True).encode()  # noqa: E731
        self.check(make.invite(make.header(make.token(self.key, dump=loose))), 1, "fixed order and spacing", "The signature is right")
        self.check(make.invite(make.header(make.token(self.key, der=True))), 1, "DER form")

    def test_numbers_in_the_call(self):
        self.check(make.invite(self.signed(), caller="+442079460007"), 1, "The caller number in the call is not the one")
        self.check(make.invite(self.signed(), called="+442079460007"), 1, "The called number in the call is not the one")
        self.check(make.invite(self.signed(), caller="02079460001"), 3, "Check again with --country")
        self.check(make.invite(self.signed(), caller="02079460001"), 0, args=self.full + ("--country", "+44"))
        asserted = make.invite(self.signed(), caller="anonymous", extra=["P-Asserted-Identity: \"X\" <sip:%2B442079460001;verstat=TN-Validation-Passed@example.com>"])
        self.check(asserted, 0, "says the signature passed")

    def test_certificates(self):
        for name, options, text in (
            ("old", {"start": -86400 * 9, "end": -86400}, "was not valid at the time of the call"), ("soon", {"start": 86400}, "was not valid at the time of the call"),
            ("nolist", {"numbers": None}, "TNAuthList"), ("one", {"numbers": "3010a20e160c343432303739343630303031"}, "covers this number"),
            ("wrongone", {"numbers": "3010a20e160c343432303739343630303039"}, "is not for this number"),
            ("range", {"numbers": "3015a1133011160c343432303739343630303030020102"}, "covers this number"),
            ("short", {"numbers": "3015a1133011160c343432303739343630303030020101"}, "is not for this number"),
        ):
            with self.subTest(name=name):
                make.cert(self.dir, name, "root", **options)
                fine = text == "covers this number"
                self.check(make.invite(make.header(make.token(self.dir / (name + ".key")))), 0 if fine else 1, text, args=("--cert", self.dir / (name + ".pem"), "--ca", self.root))

    def test_authorities(self):
        call = make.invite(self.signed())
        self.check(call, 1, "does not lead to an authority", args=("--cert", self.dir / "sp.pem", "--ca", self.root))
        make.cert(self.dir, "fake", ca=True, numbers=None)
        self.check(call, 1, "does not lead to an authority", args=("--cert", self.chain, "--ca", self.dir / "fake.pem"))
        fakes = self.dir / "fakes"
        fakes.mkdir()
        make.cert(fakes, "root", ca=True, numbers=None)  # same name, other key
        make.cert(fakes, "sp", "root")
        self.check(make.invite(make.header(make.token(fakes / "sp.key"))), 1, "does not lead to an authority", args=("--cert", fakes / "sp.pem", "--ca", self.root))
        make.cert(self.dir, "notca", "root")
        make.cert(self.dir, "child", "notca")
        both = self.dir / "both.pem"
        both.write_bytes((self.dir / "child.pem").read_bytes() + (self.dir / "notca.pem").read_bytes())
        self.check(make.invite(make.header(make.token(self.dir / "child.key"))), 1, "does not lead to an authority", args=("--cert", both, "--ca", self.root))
        make.cert(self.dir, "big", ca=True, numbers=None, curve="secp384r1", digest="-sha384")
        make.cert(self.dir, "underbig", "big", digest="-sha384")
        self.check(make.invite(make.header(make.token(self.dir / "underbig.key"))), 3, "signature this script cannot check", args=("--cert", self.dir / "underbig.pem", "--ca", self.dir / "big.pem"))
        self.check(call, 1, "has no P-256 key", args=("--cert", self.dir / "big.pem"))
        make.cert(self.dir, "oldroot", ca=True, numbers=None, start=-86400 * 9, end=-86400)
        make.cert(self.dir, "underold", "oldroot")
        self.check(make.invite(make.header(make.token(self.dir / "underold.key"))), 1, "authority certificate oldroot was not valid", args=("--cert", self.dir / "underold.pem", "--ca", self.dir / "oldroot.pem"))
        self.check(make.invite(make.header(make.token(self.dir / "root.key"))), 1, "certificate of an authority", args=("--cert", self.root, "--ca", self.root))

    def test_several_certificates(self):
        far = "https://two.example.com/sp.pem"
        second = make.header(make.token(self.dir / "other.key", {"x5u": far, "ppt": "rph"}, {"rph": {"auth": ["esnet.1"]}, "attest": None}), far, "rph")
        call = make.invite(self.signed(), second)
        both = ("--cert", "%s=%s" % (make.URL, self.chain), "--cert", "%s=%s" % (far, self.dir / "other.pem"), "--ca", self.root)
        self.check(call, 0, "Emergency or priority mark", args=both)
        self.check(call, 3, "no certificate was given for this token", args=both[:2] + both[4:])
        self.check(call, 0, args=("--cert", self.chain, "--cert", self.dir / "other.pem", "--ca", self.root))

    # ---------- forwarded calls and other types ----------

    def div(self, before, after, **changes):
        return make.header(make.token(self.key, {"ppt": "div"}, {"attest": None, "origid": None, "div": {"tn": before}, "dest": {"tn": [after]}}, **changes), ppt="div")

    def test_forwarded_call(self):
        first, last = self.div("442079460002", "442079460003"), self.div("442079460003", "442079460004")
        self.check(make.invite(self.signed(), first, called="+442079460003"), 0, "The call was forwarded", "Forwarded by: 442079460002")
        self.check(make.invite(self.signed(), last, first, called="+442079460002", sent_to="+442079460004"), 0)
        self.check(make.invite(self.signed(), last, called="+442079460004"), 1, "The called number in the call is not the one")
        self.check(make.invite(self.signed(), self.div("442079460002", "442079460003", orig={"tn": "442079460009"}), called="+442079460003"), 1)
        loop = self.div("442079460002", "442079460002")
        self.check(make.invite(self.signed(), loop, called="+442079460003"), 1)

    def test_other_types(self):
        name = make.header(make.token(self.key, {"ppt": "rcd"}, {"attest": None, "origid": None, "rcd": {"nam": "Acme | `x`\nLtd"}}), ppt="rcd")
        self.check(make.invite(self.signed(), name), 0, "Name to show: Acme / 'x'Ltd")
        self.check(make.invite(name), 0, "None of the signatures here is the normal caller ID signature")
        self.check(make.invite(self.signed(), make.header(make.token(self.key, {"ppt": "zz"}), ppt="zz")), 0, "must ignore it")

    def test_short_form(self):
        sig = make.token(self.key).split(".")[2]
        self.check(make.invite(make.header(".." + sig)), 1, "SHAKEN needs the full form")
        self.check(make.invite(make.header(".." + sig, ppt=None)), 3, "short form")

    def test_damaged_headers(self):
        good = make.token(self.key)
        for text in ("abc", "a.b.c", "....", "..", good[:-1] + "!", "e30.W10." + good.split(".")[2], make.b64(b'{"a":1,"a":2}') + "." + good.split(".", 1)[1], make.b64(b"[" * 5000) + "." + good.split(".", 1)[1]):
            with self.subTest(text=text[:20]):
                self.check(make.invite(make.header(text)), 1, "not usable")
        self.check(make.invite("dGVzdA==;info=<https://a.example.com/x>;alg=rsa-sha1"), 1, "RFC 4474")

    # ---------- what the network said ----------

    def test_no_signature(self):
        self.check(make.invite(), 3, "Between a phone system and its own provider that is normal")
        for state, code, text in (("TN-Validation-Passed", 0, "good on arrival"), ("TN-Validation-Failed", 1, "failed its check"), ("No-TN-Validation", 1, "without a signature that could be checked")):
            self.check(make.invite(extra=["P-Asserted-Identity: <tel:+442079460001;verstat=%s>" % state]), code, text)

    def test_answers(self):
        base = "\r\nVia: SIP/2.0/UDP 192.0.2.1\r\nCall-ID: a1@example.com\r\nCSeq: 1 INVITE\r\n%s\r\n"
        for line, extra, text in (
            ("SIP/2.0 436 Bad Identity Info", "", "436: the far end could not fetch"), ("SIP/2.0 428 Use Identity Header", "", "428"), ("SIP/2.0 403 Stale Date", "", "403 Stale Date"),
            ("SIP/2.0 183 Session Progress", "Reason: STIR;cause=437;text=\"unsupported credential\"\r\n", "437"), ("SIP/2.0 183 Session Progress", "Reason: SIP;cause=438;text=\"Invalid\"\r\n", "438"),
            ("SIP/2.0 183 Session Progress", "Reason: SIP;cause=403;text=\"Stale Date\"\r\n", "403 Stale Date"),
        ):
            with self.subTest(line=line):
                self.check(make.invite(self.signed()) + "\r\n" + line + base % extra, 1, "Refused with " + text)
        self.check(make.invite(self.signed()) + "\r\nSIP/2.0 403 Forbidden" + base % "", 0)
        self.check(make.invite(self.signed()) + "\r\nSIP/2.0 486 Busy Here" + base % "Reason: Q.850;cause=17\r\n", 0)

    # ---------- input ----------

    def test_logs(self):
        call = make.invite(self.signed())
        self.check("Some log line\n   " + call.replace("\r\n", "\n   ") + "\n\nnext\n", 0)
        folded = call.replace(";info=", "\r\n ;info=").replace("Identity:", "y:")
        self.check(folded, 0)
        again = make.invite(call_id="a1@example.com").replace("To: <sip:+442079460002@example.com>", "To: <sip:+442079460002@example.com>;tag=9")
        out = self.check(call + "\r\n" + call + "\r\n" + again, 0)
        self.assertEqual(out.count("\n## Call"), 1)
        self.check("Identity: " + self.signed() + "\n", 3, "Pasted header", args=self.full + ("--time", str(self.now)))
        one = make.invite(self.signed() + ", " + self.signed(attest="C"))
        self.assertEqual(self.check(one, 1).count("### Caller ID signature"), 2)

    def test_captures(self):
        call, now = make.invite(self.signed(iat=self.now), body="v=0\r\n" * 3, when=self.now).encode(), self.now + 2.5
        half = 400
        ways = {
            "udp": make.pcap([(now, make.ipv4(make.udp(call), 17))]), "pcapng": make.pcapng([(now, make.ipv4(make.udp(call), 17))]),
            "ethernet, vlan": make.pcap([(now, bytes(12) + b"\x81\0\0\5\x08\0" + make.ipv4(make.udp(call), 17))], link=1),
            "ipv6": make.pcap([(now, make.ipv6(make.udp(call), 17))]),
            "fragments, last first": make.pcap([(now, make.ipv4(make.udp(call)[half:], 17, half)), (now, make.ipv4(make.udp(call)[:half], 17, 0, True))]),
            "tcp": make.pcap([(now, make.ipv4(make.tcp(b"", 2 ** 32 - 101, 2), 6)), (now, make.ipv4(make.tcp(call[half:], 2 ** 32 - 100 + half), 6)), (now, make.ipv4(make.tcp(call[:half], 2 ** 32 - 100), 6)),
                              (now, make.ipv4(make.tcp(call[:half], 2 ** 32 - 100), 6))]),
        }
        for name, raw in ways.items():
            with self.subTest(way=name):
                self.check(raw, 0, "2 seconds between signing and the call, by the time of the capture")

    def test_two_calls_on_one_connection(self):
        two = (make.invite(self.signed(), call_id="1", body="v=0\r\n") + make.invite(self.signed(attest="C"), call_id="2")).encode()
        out = self.check(make.pcap([(self.now, make.ipv4(make.tcp(two, 1), 6))]), 1)
        self.assertEqual(out.count("\n## Call"), 2)

    def test_incomplete_captures_are_never_fine(self):
        call = make.invite(self.signed()).encode()
        good = (self.now, make.ipv4(make.udp(call), 17))
        self.check(make.pcap([good, (self.now, make.ipv4(make.udp(call)[:400], 17, 0, True, 9))]), 3, "a piece is missing")
        self.check(make.pcap([good, (self.now, make.ipv4(make.tcp(b"\x16\x03\x01" + bytes(50), 5), 6))]), 3, "encrypted (TLS)")
        self.check(make.pcap([(self.now, make.ipv4(make.tcp(b"\x16\x03\x01" + bytes(50), 5), 6))]), 3, "encrypted (TLS)")
        self.assertNotEqual(run(make.pcap([good], cut=500), *self.full)[0], 0)
        self.assertNotEqual(run(make.pcap([good])[:-30], *self.full)[0], 0)
        missing = make.pcap([(self.now, make.ipv4(make.tcp(call[:400], 1), 6)), (self.now, make.ipv4(make.tcp(call[500:], 501), 6))])
        self.assertNotEqual(run(missing, *self.full)[0], 0)

    def test_large_and_hostile_input_is_quick(self):
        began = time.time()
        call = make.invite(self.signed()).encode()
        stream, piece = call + bytes(6000000) + call, 1400
        self.check(make.pcap([(self.now, make.ipv4(make.tcp(stream[i:i + piece], i), 6)) for i in range(0, len(stream), piece)]), 0)
        size = 200000
        for text in ("SIP/2.0 200" + " " * size + "x", "eyJ" * size, "eyJa.a." + "a;" * size, "Identity: " + "," * size, "\n ".join("a" * size), make.invite("a.b.c;" + "info=" * size),
                     make.invite(extra=["P-Asserted-Identity: " + "sip:verstat=" * 20000]), "SIP/2.0 183 x\nReason: " + "SIP;cause=" * 20000 + "\n\n"):
            run(text)
        self.assertLess(time.time() - began, 20)

    def test_cut_capture_is_could_not_check(self):
        call = make.invite(self.signed()).encode()
        packet = make.ipv4(make.udp(call), 17)
        start = len(packet) - len(call)
        for cut in (start + 120, start + call.index(b"Identity: ") + 60, start + call.index(b";info=") + 3):
            code, out, _ = run(make.pcap([(self.now, packet)], cut=cut), *self.full)
            self.assertEqual(code, 3, out)
            self.assertIn("**Could not check", out)
            self.assertNotIn("There is no signature", out)
            self.assertNotIn("FAIL", out)

    def test_unusable_input(self):
        for raw in (b"", b"hello", bytes(200), make.pcap([]), b"\xd4\xc3\xb2\xa1", b"\x0a\x0d\x0d\x0a" + bytes(30)):
            self.assertEqual(run(raw)[0], 3)
        self.assertEqual(run("x", "--cert", "/nonexistent")[0], 3)
        self.assertEqual(run("x", "--time", "yesterday")[0], 2)
        self.assertEqual(run("x", "--time", "2026-01-31T14:05:00")[0], 2)
        self.assertEqual(run("x", "--country", "0")[0], 2)

    def test_damaged_input_never_crashes(self):
        call = make.invite(self.signed()).encode()
        raw = make.pcap([(self.now, make.ipv4(make.udp(call), 17))])
        for spot in range(0, 110):
            for value in (0, 255):
                self.assertIn(run(raw[:spot] + bytes([value]) + raw[spot + 1:])[0], (1, 3))
        der = base64.b64decode(b"".join((self.dir / "sp.pem").read_bytes().split(b"-----")[2].split()))
        for spot in range(len(der)):
            for piece in (der[:spot], der[:spot] + bytes([der[spot] ^ 255]) + der[spot + 1:]):
                with contextlib.suppress(es256.CannotCheck):
                    es256.read_certificate(piece)

    # ---------- report ----------

    def test_report(self):
        call = make.invite(self.signed())
        code, out, _ = run(call, "--json", *self.full)
        data = json.loads(out)
        self.assertEqual((code, data["exit"], len(data["calls"][0]["signatures"])), (0, 0, 1))
        for extra in ((), ("--json",)):
            self.assertNotRegex(run(call, "--mask", *self.full, *extra)[1], "442079460001|442079460002")
        target = self.dir / "report.md"
        self.assertEqual(run(call, "-o", target, *self.full)[0], 0)
        self.assertIn("Signature check".lower(), target.read_text().lower())
        self.assertEqual(run(call, "-o", target, *self.full)[0], 2)

    def test_private_key_is_never_shown(self):
        mixed = self.dir / "mixed.pem"
        mixed.write_bytes(self.key.read_bytes() + self.chain.read_bytes())
        out = self.check(make.invite(self.signed()), 0, args=("--cert", mixed, "--ca", self.root))
        self.assertNotIn("PRIVATE", out)
        self.assertEqual(run("x", "--cert", self.key)[0], 3)

    def test_no_network_and_no_commands(self):
        with mock.patch("socket.socket", side_effect=AssertionError("network")), mock.patch("subprocess.Popen", side_effect=AssertionError("command")) as popen:
            code = run(LIBSTIRSHAKEN, *self.full)[0]
        self.assertEqual((code, popen.called), (1, False))
        for script in SCRIPTS.glob("*.py"):
            self.assertIsNone(re.search(r"^\s*(import|from) (socket|ssl|subprocess|urllib\.request|http)", script.read_text(), re.M))


class OtherMakers(unittest.TestCase):
    def test_signed_by_real_systems(self):
        folder = ROOT / "tests" / "fixtures" / "caller-id"
        for name in ("asterisk.pcap", "secsipidx.txt"):
            with self.subTest(name=name):
                raw = (folder / name).read_bytes()
                code, out, _ = run(raw, "--cert", folder / "sp.pem", "--ca", folder / "root.pem")
                self.assertEqual(code, 0, out)
                self.assertIn("Level A", out)
                spot = raw.index(b".eyJ") + 40
                self.assertEqual(run(raw[:spot] + (b"A" if raw[spot:spot + 1] != b"A" else b"B") + raw[spot + 1:], "--cert", folder / "sp.pem", "--ca", folder / "root.pem")[0], 1)

    def test_libstirshaken_manual(self):
        code, out, _ = run(LIBSTIRSHAKEN, "--time", "1616442530")
        self.assertEqual(code, 1)
        self.assertIn("7 seconds between signing and the call", out)
        self.assertIn("no country code", out)
        self.assertIn("NOT CHECKED: The signature", out)
        self.assertNotIn("fixed order", out)


if __name__ == "__main__":
    unittest.main()
