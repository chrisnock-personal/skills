"""phone-system-certificates, against TLS servers on this machine. Certificates are made by openssl when the tests start."""
import contextlib
import io
import json
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "skills" / "phone-system-certificates" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import certificates as cl  # noqa: E402
import check_certs as cc  # noqa: E402

DAY = 86400
NAME = "pbx.example.com"
CNF = """[ca]
default_ca=d
[d]
database=index
new_certs_dir=.
rand_serial=yes
default_md=sha256
policy=p
unique_subject=no
email_in_dn=no
[p]
commonName=supplied
[root]
basicConstraints=critical,CA:TRUE
subjectKeyIdentifier=hash
"""


class Maker:
    """Makes certificates with any dates, names and issuer."""

    def __init__(self, folder):
        self.folder, self.count = pathlib.Path(folder), 0
        (self.folder / "index").write_text("")
        (self.folder / "ca.cnf").write_text(CNF)
        for key in ("root", "inter", "leaf", "other"):
            self.run("genrsa", "-out", key + ".key", "2048")
        self.root = self.make("Example Root", None, "root", ca=True, days=(-900, 900))
        self.inter = self.make("Example Intermediate", None, "inter", ca=True, days=(-900, 900), by=(self.root, "root"))

    def run(self, *args):
        subprocess.run(["openssl", *args], cwd=str(self.folder), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60)

    def make(self, name, san="DNS:" + NAME, key="leaf", ca=False, days=(-10, 200.5), by=None, extra="", digest="sha256"):
        self.count += 1
        stem = "c%d" % self.count
        start, end = (time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + d * DAY)) for d in days)
        lines = ["[e]", "basicConstraints=critical,CA:TRUE" if ca else "basicConstraints=CA:FALSE", "subjectKeyIdentifier=hash"]
        if by:
            lines.append("authorityKeyIdentifier=keyid")
        if san:
            lines.append("subjectAltName=" + san)
        (self.folder / (stem + ".ext")).write_text("\n".join(lines + [extra]) + "\n")
        self.run("req", "-new", "-key", key + ".key", "-out", stem + ".csr", "-subj", "/CN=" + name)
        signer = ["-cert", by[0].name, "-keyfile", by[1] + ".key"] if by else ["-selfsign", "-keyfile", key + ".key"]
        self.run("ca", "-config", "ca.cnf", "-batch", "-notext", "-md", digest, *signer, "-extfile", stem + ".ext", "-extensions", "e",
                 "-startdate", start, "-enddate", end, "-in", stem + ".csr", "-out", stem + ".pem")
        return self.folder / (stem + ".pem")

    def leaf(self, san="DNS:" + NAME, **more):
        return self.make(NAME, san, by=(self.inter, "inter"), **more)

    def bundle(self, *files):
        self.count += 1
        out = self.folder / ("b%d.pem" % self.count)
        out.write_bytes(b"".join(f.read_bytes() for f in files))
        return out


class Server:
    """A TLS server that answers SIP OPTIONS, like a phone system."""
    silent = needs_name = False

    def __init__(self, chain, key, newest=None, oldest=None, client_ca=None, no_sni=None, answer=b"SIP/2.0 200 OK\r\n\r\n", plain=False):
        self.answer, self.plain, self.seen, self.count = answer, plain, [], 0
        self.context = self.make_context(chain, key)
        if newest:
            self.context.maximum_version = newest
        if oldest:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                self.context.minimum_version = oldest
        if client_ca:
            self.context.verify_mode = ssl.CERT_REQUIRED
            self.context.load_verify_locations(client_ca)
        if no_sni:
            other = self.make_context(*no_sni)

            def choose(sock, name, _):
                if name is None:
                    sock.context = other
            self.context.sni_callback = choose
        if self.needs_name:
            self.context.sni_callback = lambda sock, name, _: None if name else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    @staticmethod
    def make_context(chain, key):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(chain), str(key))
        return context

    def loop(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            self.count += 1
            threading.Thread(target=self.one, args=(raw,), daemon=True).start()

    def one(self, raw):
        with contextlib.suppress(OSError, ValueError):
            raw.settimeout(5)
            if self.plain:
                raw.sendall(b"SIP/2.0 400 Bad Request\r\n\r\n")
                raw.close()
                return
            with self.context.wrap_socket(raw, server_side=True) as tls:
                data = tls.recv(4096)
                self.seen.append(data)
                if data and self.silent:
                    time.sleep(1)
                if data and self.answer:
                    tls.sendall(self.answer)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()


def run(*args):
    """(exit code, results, stderr) of the command with --json."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cc.main([*map(str, args), "--json"])
    return code, json.loads(out.getvalue())["results"] if out.getvalue() else None, err.getvalue()


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command to make test certificates")
class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not hasattr(Base, "m"):
            Base.folder = tempfile.TemporaryDirectory()
            unittest.addModuleCleanup(Base.folder.cleanup)
            m = Base.m = Maker(Base.folder.name)
            Base.good = m.leaf()
            Base.full = m.bundle(Base.good, m.inter)
            Base.key = m.folder / "leaf.key"

    def live(self, chain, *args, name=NAME, server=None, **more):
        """Run the host check against a server with this chain. Returns (exit code, result, server)."""
        with Server(chain, self.key, **more) as s:
            code, results, err = run("host", "sips:%s:%d" % (name, s.port), "--connect", "127.0.0.1", "--timeout", 4, *args)
            self.assertEqual(err, "")
            time.sleep(0.05)
            return code, results[0], s

    def has(self, result, level, words):
        self.assertTrue(any(f["level"] == level and words in f["text"] for f in result["findings"]), (level, words, result["findings"]))

    def lacks(self, result, words):
        self.assertFalse(any(words in f["text"] for f in result["findings"]), result["findings"])


class LiveServices(Base):
    def test_valid_is_fine_and_sends_nothing(self):
        code, r, s = self.live(self.full, "--ca", self.m.root)
        self.assertEqual((code, r["result"]), (0, "ok"), r)
        self.assertFalse(any(s.seen), "only a handshake is allowed")
        self.assertLessEqual(s.count, 6)

    def test_expired(self):
        for signed in (True, False):
            pem = self.m.bundle(self.m.leaf(days=(-90, -3)), self.m.inter) if signed else self.m.make(NAME, days=(-90, -3))
            code, r, _ = self.live(pem, "--ca", self.m.root)
            self.assertEqual(code, 1)
            self.has(r, "fail", "expired on")
            self.lacks(r, "missing")

    def test_ends_soon(self):
        for days, level in ((20.5, "warn"), (3.5, "fail"), (31.5, "ok")):
            _, r, _ = self.live(self.m.bundle(self.m.leaf(days=(-90, days)), self.m.inter), "--ca", self.m.root)
            self.has(r, level, "in %d days" % days)

    def test_not_valid_yet(self):
        code, r, _ = self.live(self.m.bundle(self.m.leaf(days=(3, 90)), self.m.inter), "--ca", self.m.root)
        self.assertEqual(code, 1)
        self.has(r, "fail", "not valid yet")

    def test_wrong_name(self):
        code, r, _ = self.live(self.full, "--ca", self.m.root, name="sip.example.org")
        self.assertEqual(code, 1)
        self.has(r, "fail", "sip.example.org is not in the certificate. It lists: pbx.example.com")

    def test_every_given_name_is_checked(self):
        code, r, _ = self.live(self.full, "--ca", self.m.root, "--name", NAME, "--name", "192.0.2.5")
        self.assertEqual(code, 1)
        self.has(r, "ok", "pbx.example.com is in")
        self.has(r, "fail", "192.0.2.5 is not in the certificate")

    def test_missing_intermediate(self):
        code, r, _ = self.live(self.good, "--ca", self.m.root)
        self.assertEqual(code, 1)
        self.has(r, "fail", "Its issuer, Example Intermediate, is not included")

    def test_missing_intermediate_of_a_public_authority_says_so(self):
        pem = self.m.leaf(extra="authorityInfoAccess=caIssuers;URI:http://ca.example.com/i.cer")
        self.has(self.live(pem, "--ca", self.m.root)[1], "fail", "usually a missing intermediate")

    def test_private_authority_and_self_signed_are_warnings(self):
        code, r, _ = self.live(self.m.bundle(self.good, self.m.inter, self.m.root))
        self.assertEqual(code, 1)
        self.has(r, "warn", "Signed by Example Root, a private authority")
        own = self.m.make(NAME)
        code, r, _ = self.live(own)
        self.assertEqual((code, r["result"]), (1, "warn"))
        self.has(r, "warn", "Self-signed")
        self.assertEqual(self.live(own, "--ca", own)[0], 0)

    def test_complete_private_chain_without_ca_is_not_called_incomplete(self):
        code, r, _ = self.live(self.full)
        self.assertEqual((code, r["result"]), (1, "warn"))
        self.has(r, "warn", "check again with its certificate as --ca")
        self.has(r, "warn", "nothing is missing here")
        self.has(self.live(self.good)[1], "fail", "an intermediate is missing")
        other = self.m.make("Other Root", None, "other", ca=True)
        self.has(self.live(self.full, "--ca", other)[1], "fail", "wrong --ca file")

    def test_forged_issuer_is_not_accepted(self):
        """Same names and key ids as the real intermediate, but signed by another key."""
        fake_root = self.m.make("Example Root", None, "other", ca=True)
        fake = self.m.make("Example Intermediate", None, "inter", ca=True, by=(fake_root, "other"))
        code, r, _ = self.live(self.m.bundle(self.good, fake), "--ca", self.m.root)
        self.assertEqual(code, 1)
        self.lacks(r, "Signed by the authority in the --ca file")

    def test_expired_intermediate(self):
        old = self.m.make("Example Intermediate", None, "inter", ca=True, days=(-900, -5), by=(self.m.root, "root"))
        code, r, _ = self.live(self.m.bundle(self.good, old), "--ca", self.m.root)
        self.assertEqual(code, 1)
        self.has(r, "fail", "authority certificate Example Intermediate expired")

    def test_wrong_order(self):
        middle = self.m.make("Example Second", None, "other", ca=True, by=(self.m.inter, "inter"))
        leaf = self.m.make(NAME, by=(middle, "other"))
        self.has(self.live(self.m.bundle(leaf, self.m.inter, middle), "--ca", self.m.root)[1], "warn", "not sent in order")
        self.lacks(self.live(self.m.bundle(leaf, middle, self.m.inter), "--ca", self.m.root)[1], "not sent in order")

    def test_every_tls_version_and_the_older_way_of_reading(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for old_python in (False, True):
                if old_python and version == ssl.TLSVersion.TLSv1_3:
                    continue
                keep = cc.whole_chain
                if old_python:
                    cc.whole_chain = lambda tls: []
                try:
                    code, r, _ = self.live(self.full, "--ca", self.m.root, newest=version)
                finally:
                    cc.whole_chain = keep
                self.assertEqual((code, r["tls"]), (0, version.name.replace("_", ".")), r)

    def test_tls13_only_server_is_never_called_fine_when_it_cannot_be_read(self):
        code, r, _ = self.live(self.full, "--ca", self.m.root, oldest=ssl.TLSVersion.TLSv1_3)
        if sys.version_info >= (3, 10):
            self.assertEqual(code, 0, r)
        else:
            self.assertEqual((code, r["result"]), (3, "unknown"), r)

    def test_old_tls_is_reported(self):
        self.has(self.live(self.full, "--ca", self.m.root, oldest=ssl.TLSVersion.TLSv1)[1], "warn", "still accepts TLSv1.1")

    def test_other_certificate_without_sni(self):
        other = self.m.make("default.example.com", "DNS:default.example.com")
        self.has(self.live(self.full, "--ca", self.m.root, no_sni=(other, self.key))[1], "warn", "gets another certificate: default.example.com")

    def test_server_that_asks_for_a_client_certificate(self):
        for newest in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            code, r, _ = self.live(self.full, "--ca", self.m.root, "--options", client_ca=str(self.m.root), newest=newest)
            self.has(r, "ok", "is in the certificate")
            self.has(r, "ok", "Signed by the authority")
            self.assertEqual(code, 3)
            self.has(r, "unknown", "mutual TLS")
            self.lacks(r, "no SIP answer")

    def test_signature_verdict_when_a_client_certificate_is_wanted(self):
        """The server's own certificate is judged before it can refuse us, so OK must be earned there too."""
        wrong = self.m.make("Example Root", None, "other", ca=True)  # same name, another key
        for newest in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for ca, signed in ((self.m.root, True), (wrong, False)):
                code, r, _ = self.live(self.full, "--ca", ca, client_ca=str(self.m.root), newest=newest)
                self.assertEqual(any("Signed by the authority" in f["text"] for f in r["findings"]), signed, r)
                if not signed:
                    self.assertEqual(code, 1)

    def test_other_errors_never_count_as_signed(self):
        real = cc.talk

        def talk(where, name, context, *rest):
            result = real(where, name, context, *rest)
            result["error"] = ssl.SSLError(1, "[SSL: BAD_SIGNATURE] bad signature")
            return result
        with mock.patch.object(cc, "talk", talk):
            code, r, _ = self.live(self.full, "--ca", self.m.root)
        self.lacks(r, "Signed by")
        self.has(r, "unknown", "Who signed it could not be checked")
        self.assertEqual(code, 3)

    def test_server_that_refuses_callers_without_sni(self):
        with mock.patch.object(Server, "needs_name", True):
            code, r, _ = self.live(self.full, "--ca", self.m.root)
        self.has(r, "unknown", "does not say which name it wants")
        self.assertEqual(code, 3)

    def test_service_still_uses_the_old_certificate(self):
        new = self.m.leaf(days=(-1, 300))
        code, r, _ = self.live(self.full, "--ca", self.m.root, "--expect", new)
        self.assertEqual(code, 1)
        self.has(r, "fail", "may need a reload or restart")
        self.has(self.live(self.full, "--ca", self.m.root, "--expect", self.good)[1], "ok", "uses the certificate in the --expect file")

    def test_sip_options_only_when_asked(self):
        code, r, s = self.live(self.full, "--ca", self.m.root, "--options")
        self.assertEqual(code, 0)
        self.has(r, "ok", "It answers SIP: SIP/2.0 200 OK")
        sent = [d for d in s.seen if d]
        self.assertEqual(len(sent), 1)
        self.assertTrue(sent[0].startswith(b"OPTIONS sip:pbx.example.com;transport=tls SIP/2.0\r\n") and sent[0].endswith(b"\r\n\r\n"))
        self.has(self.live(self.full, "--ca", self.m.root, "--options", answer=None)[1], "unknown", "ended the connection without an answer")

    def test_dropped_without_an_alert_is_not_checked(self):
        """Some servers that want a client certificate just close, others stay silent."""
        code, r, _ = self.live(self.full, "--ca", self.m.root, "--options", answer=None)
        self.assertEqual(code, 3, r)
        self.lacks(r, "no SIP answer")
        with mock.patch.object(Server, "silent", True):
            code, r, _ = self.live(self.full, "--ca", self.m.root, "--options", "--timeout", 0.5)
        self.assertEqual(code, 1)
        self.has(r, "warn", "no SIP answer")

    def test_options_is_never_skipped_silently(self):
        code, r, s = self.live(self.full, "--ca", self.m.root, "--options", "--quick")
        self.assertEqual(code, 0)
        self.has(r, "ok", "It answers SIP")
        self.assertEqual(len([d for d in s.seen if d]), 1)
        with Server(self.full, self.key) as s:
            _, results, _ = run("host", "https://127.0.0.1:%d" % s.port, "--options", "--ca", self.m.root)
        self.has(results[0], "info", "No SIP request was sent")

    def test_findings_survive_when_later_connections_are_refused(self):
        """A system that bans an address after a few connections must not hide an expired certificate."""
        old = self.m.bundle(self.m.leaf(days=(-90, -3)), self.m.inter)
        real, allowed = cc.talk, 1 if sys.version_info >= (3, 10) else 2
        for more in (0, 1):
            left = [allowed + more]

            def talk(*args):
                left[0] -= 1
                if left[0] < 0:
                    raise cl.CannotCheck("no connection")
                return real(*args)
            with mock.patch.object(cc, "talk", talk):
                code, r, _ = self.live(old, "--ca", self.m.root, "--options")
            self.assertEqual(code, 1)
            self.has(r, "fail", "expired on")
            self.has(r, "unknown", "could not be done: no connection")

    def test_quick_uses_fewer_connections(self):
        self.assertEqual(self.live(self.full, "--ca", self.m.root, "--quick")[2].count, 2 if sys.version_info >= (3, 10) else 3)

    def test_what_cannot_be_checked_is_never_fine(self):
        code, r, _ = self.live(self.full, plain=True)
        self.assertEqual((code, r["result"]), (3, "unknown"))
        with socket.create_server(("127.0.0.1", 0)) as quiet:  # accepts, says nothing
            start = time.monotonic()
            code, results, _ = run("host", "127.0.0.1:%d" % quiet.getsockname()[1], "--timeout", 0.5)
            self.assertEqual((code, results[0]["result"]), (3, "unknown"))
            self.assertLess(time.monotonic() - start, 4)
            port = quiet.getsockname()[1]
        code, results, _ = run("host", "127.0.0.1:%d" % port, "--timeout", 1)
        self.assertEqual((code, results[0]["result"]), (3, "unknown"))

    def test_one_dead_host_does_not_hide_the_others(self):
        with Server(self.full, self.key) as s:
            code, results, _ = run("host", "127.0.0.1:1", "127.0.0.1:%d" % s.port, "--timeout", 2)
        self.assertEqual([r["result"] for r in results], ["unknown", "fail"])
        self.assertEqual(code, 1)


class Files(Base):
    def check(self, path, *args):
        code, results, err = run("file", path, *args)
        self.assertEqual(err, "")
        return code, results[0]

    def test_valid_chain(self):
        code, r = self.check(self.full, "--name", NAME, "--ca", self.m.root)
        self.assertEqual((code, r["result"]), (0, "ok"), r)
        self.has(r, "ok", "does not test the signatures")

    def test_problems(self):
        cases = ((self.m.leaf(days=(-90, -3)), "fail", "expired"), (self.m.leaf(days=(-90, 12.5)), "warn", "in 12 days"),
                 (self.good, "fail", "Example Intermediate, is not included"), (self.m.make(NAME), "warn", "Self-signed"),
                 (self.m.bundle(self.good, self.m.inter, self.m.root), "warn", "private authority"))
        for path, level, words in cases:
            with self.subTest(words):
                code, r = self.check(path, "--name", NAME)
                self.assertEqual(code, 1)
                self.has(r, level, words)

    def test_name_not_given_is_said(self):
        code, r = self.check(self.full, "--ca", self.m.root)
        self.assertEqual(code, 3)
        self.has(r, "unknown", "name was not checked")

    def test_der(self):
        der = self.m.folder / "good.cer"
        der.write_bytes(ssl.PEM_cert_to_DER_cert(self.good.read_text()))
        self.has(self.check(der, "--name", NAME)[1], "ok", "is in the certificate")

    def test_openssl_trusted_form(self):
        out = self.m.folder / "trusted.pem"
        self.m.run("x509", "-in", self.good.name, "-trustout", "-addtrust", "serverAuth", "-out", out.name)
        self.assertIn("TRUSTED", out.read_text())
        self.assertEqual(self.check(out)[1]["sha256"], self.check(self.good)[1]["sha256"])

    def test_private_key_is_skipped_and_never_shown(self):
        secret = self.key.read_text()
        both = self.m.bundle(self.key, self.full)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cc.main(["file", str(both), "--name", NAME, "--ca", str(self.m.root)]), 0)
        self.assertIn("also holds a private key", out.getvalue())
        for line in secret.splitlines()[1:-1]:
            self.assertNotIn(line, out.getvalue())
        code, r = self.check(self.key)
        self.assertEqual(code, 3)
        self.has(r, "unknown", "private key and no certificate")

    def test_unreadable_files(self):
        whole = self.good.read_bytes()
        for name, data in (("empty", b""), ("text", b"hello"), ("p12", b"\x30\x03\x02\x01\x03"), ("cut", whole[:-200] + b"\n-----END CERTIFICATE-----\n"),
                           ("noise", b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"), ("big", b"x" * (cl.MAX_FILE + 1))):
            with self.subTest(name):
                path = self.m.folder / ("bad-" + name)
                path.write_bytes(data)
                code, r = self.check(path)
                self.assertEqual((code, r["result"]), (3, "unknown"))
        self.assertEqual(self.check(self.m.folder / "nothing-here")[0], 3)

    def test_damaged_bytes_never_crash(self):
        der = ssl.PEM_cert_to_DER_cert(self.good.read_text())
        for at in range(len(der)):
            for data in (der[:at], der[:at] + bytes([der[at] ^ 0xFF]) + der[at + 1:]):
                with contextlib.suppress(cl.CannotCheck):
                    cl.read_certificate(data)

    def test_weak_keys_signatures_and_uses(self):
        self.m.run("genrsa", "-out", "weak.key", "1024")
        self.has(self.check(self.m.make(NAME, key="weak"))[1], "fail", "weak RSA key of 1024 bits")
        self.has(self.check(self.m.leaf(digest="sha1"))[1], "fail", "signed with SHA-1")
        self.has(self.check(self.m.leaf(extra="extendedKeyUsage=clientAuth"))[1], "fail", "not meant for servers")
        self.has(self.check(self.m.leaf(extra="extendedKeyUsage=serverAuth"))[1], "info", "mutual TLS")
        self.lacks(self.check(self.m.leaf(extra="extendedKeyUsage=serverAuth,clientAuth"))[1], "mutual TLS")

    def test_elliptic_curve_keys(self):
        for curve, bits in (("prime256v1", 256), ("secp384r1", 384)):
            self.m.run("ecparam", "-name", curve, "-genkey", "-noout", "-out", "ec.key")
            pem = self.m.make(NAME, key="ec")
            self.assertEqual(cl.read_file(pem)[0][0]["key"], ("EC", bits))

    def test_text_from_a_certificate_cannot_break_the_report(self):
        odd = self.m.make("a | b `x`", "URI:sip:evil|example")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cc.main(["file", str(odd), "--name", NAME])
        self.assertIn("a / b 'x'", out.getvalue())
        self.assertNotIn("evil|", out.getvalue())


class Names(unittest.TestCase):
    def judge(self, name, sip=True, subject="x", **has):
        return cl.name_finding({"dns": [], "uri": [], "ip": [], "subject": subject, **has}, name, sip)[0]

    def test_rules(self):
        dns = {"dns": ["pbx.example.com"]}
        wild = {"dns": ["*.example.com"]}
        self.assertEqual(self.judge("PBX.example.com.", **dns), "ok")
        self.assertEqual(self.judge("sip.example.com", **dns), "fail")
        self.assertEqual(self.judge("pbx.example.com", **wild), "warn")
        self.assertEqual(self.judge("pbx.example.com", sip=False, **wild), "ok")
        self.assertEqual(self.judge("a.pbx.example.com", sip=False, **wild), "fail")
        self.assertEqual(self.judge("example.com", sip=False, **wild), "fail")
        self.assertEqual(self.judge("example.com", sip=False, dns=["*.com"]), "fail")

    def test_sip_uri_names(self):
        for uri, level in (("sip:example.com", "ok"), ("sips:EXAMPLE.com;x=y", "ok"), ("sip:alice@example.com", "fail"), ("https://example.com", "fail")):
            self.assertEqual(self.judge("example.com", uri=[uri]), level, uri)
        self.assertEqual(self.judge("example.com", sip=False, uri=["sip:example.com"]), "fail")

    def test_addresses_and_old_common_name(self):
        self.assertEqual(self.judge("192.0.2.1", ip=["192.0.2.1"]), "ok")
        self.assertEqual(self.judge("2001:db8:0::1", ip=["2001:db8::1"]), "ok")
        self.assertEqual(self.judge("192.0.2.1", dns=["192.0.2.1"]), "fail")
        self.assertEqual(self.judge("pbx.example.com", subject="pbx.example.com"), "warn")
        self.assertEqual(self.judge("pbx.example.com", subject="pbx.example.com", dns=["other.example.com"]), "fail")


class Command(Base):
    def test_targets(self):
        for text, want in (("pbx.example.com", ("pbx.example.com", 5061, True)), ("sips:pbx.example.com:5071", ("pbx.example.com", 5071, True)),
                           ("https://pbx.example.com/", ("pbx.example.com", 443, False)), ("[2001:db8::1]:5061", ("2001:db8::1", 5061, True)),
                           ("tls://192.0.2.1", ("192.0.2.1", 5061, True))):
            self.assertEqual(cc.parse_target(text), want)
        for bad in ("", "-x", "a b", "sip:alice@example.com", "h:0", "h:70000", "http://x", "192.0.2.0/24", "https://x/path"):
            with self.assertRaises(ValueError, msg=bad):
                cc.parse_target(bad)

    def test_wrong_use_is_exit_2(self):
        self.assertEqual(run("host", "a.example.com", "b.example.com", "--name", "x")[0], 2)
        self.assertEqual(run("host", "192.0.2.0/24")[0], 2)
        self.assertEqual(run("file", self.good, "--warn-days", 3)[0], 2)
        self.assertEqual(run("file", self.good, "--ca", self.key)[0], 2)

    def test_starts_alone_and_isolated(self):
        for how in ([], ["-I"]):
            done = subprocess.run([sys.executable, *how, str(SCRIPTS / "check_certs.py"), "--help"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_output_never_overwrites(self):
        out = self.m.folder / "report.md"
        with contextlib.redirect_stdout(io.StringIO()):
            cc.main(["file", str(self.full), "-o", str(out)])
        before = out.read_text()
        self.assertIn("# Phone system certificates", before)
        self.assertEqual(run("file", self.good, "-o", out)[0], 2)
        self.assertEqual(out.read_text(), before)

    def test_scripts_run_no_commands_and_know_no_addresses(self):
        for f in SCRIPTS.glob("*.py"):
            text = f.read_text()
            self.assertIsNone(re.search(r"subprocess|os\.system|eval\(|exec\(|urllib|http\.client|load_cert_chain", text), f.name)
            self.assertLess(len(text), 20 * 1024)


class ExpiredAuthority(Base):
    """#32: an expired authority fails the file check, even when the leaf is in date."""

    def test_expired_ca_given_with_ca_is_a_fail(self):
        expired = self.m.make("Example Expired Root", None, "root", ca=True, days=(-900, -3))
        leaf = self.m.make(NAME, key="leaf", by=(expired, "root"))
        code, results, err = run("file", leaf, "--name", NAME, "--ca", expired)
        self.assertEqual(err, "")
        self.assertEqual(code, 1, results)
        levels = [f["level"] for f in results[0]["findings"]]
        self.assertIn("fail", levels, results[0]["findings"])
        self.assertTrue(any("Example Expired Root expired" in f["text"] for f in results[0]["findings"]))


if __name__ == "__main__":
    unittest.main()
