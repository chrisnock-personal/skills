"""Offline tests for skills/sip-troubleshooting/scripts/sip_pcap_check.py using hand-built captures."""
import contextlib
import importlib.util
import io
import ipaddress
import os
import struct
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "skills", "sip-troubleshooting", "scripts", "sip_pcap_check.py")
spec = importlib.util.spec_from_file_location("sip_pcap_check", SCRIPT)
chk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chk)

PHONE, PBX, NAT_PUB = "192.168.1.10", "192.168.1.20", "203.0.113.5"


def frame(src, sport, dst, dport, payload, dscp=0, flags=0):
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, dscp << 2, 20 + len(udp), 1, flags, 64, 17, 0,
                     ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed)
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip + udp


def sip(first, call_id, cseq, sdp=None, frm="<sip:100@example.test>", to="<sip:200@example.test>"):
    body = sdp or ""
    lines = [first, "Via: SIP/2.0/UDP x;branch=z9hG4bK1", "From: %s;tag=a" % frm, "To: %s" % to,
             "Call-ID: %s" % call_id, "CSeq: %s" % cseq, "Content-Length: %d" % len(body)]
    if sdp:
        lines.insert(5, "Content-Type: application/sdp")
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()


def sdp(ip, port, pts="0 101", proto="RTP/AVP"):
    return ("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d %s %s\r\n"
            "a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"
            % (ip, ip, port, proto, pts))


def rtp(t0, src, sport, dst, dport, n=50, ssrc=1, pt=0, skip=(), dscp=46):
    out = []
    for i in range(n):
        if i in skip:
            continue
        pl = struct.pack(">BBHII", 0x80, pt, i, i * 160, ssrc) + b"\xff" * 160
        out.append((t0 + i * 0.02, frame(src, sport, dst, dport, pl, dscp)))
    return out


def call(caller=PHONE, caller_sdp_ip=PHONE, to_caller=True, to_callee=True, skip=(), final=None,
         acks=True):
    cid = "call-1"
    pk = [(1.0, frame(caller, 5060, PBX, 5060, sip("INVITE sip:200@example.test SIP/2.0", cid,
                                                     "1 INVITE", sdp(caller_sdp_ip, 4000)))),
          (1.01, frame(PBX, 5060, caller, 5060, sip("SIP/2.0 100 Trying", cid, "1 INVITE")))]
    if final:
        pk.append((1.5, frame(PBX, 5060, caller, 5060, sip("SIP/2.0 " + final, cid, "1 INVITE"))))
        return pk
    pk.append((2.0, frame(PBX, 5060, caller, 5060, sip("SIP/2.0 200 OK", cid, "1 INVITE", sdp(PBX, 10000)))))
    if acks:
        pk.append((2.05, frame(caller, 5060, PBX, 5060, sip("ACK sip:200@example.test SIP/2.0", cid, "1 ACK"))))
    else:
        pk += [(2.5, frame(PBX, 5060, caller, 5060, sip("SIP/2.0 200 OK", cid, "1 INVITE", sdp(PBX, 10000)))),
               (3.5, frame(PBX, 5060, caller, 5060, sip("SIP/2.0 200 OK", cid, "1 INVITE", sdp(PBX, 10000))))]
    if to_callee:
        pk += rtp(2.1, caller, 4000, PBX, 10000, ssrc=1, skip=skip)
    if to_caller:
        pk += rtp(2.1, PBX, 10000, caller, 4000, ssrc=2)
    pk.append((4.0, frame(caller, 5060, PBX, 5060, sip("BYE sip:200@example.test SIP/2.0", cid, "2 BYE"))))
    pk.append((4.01, frame(PBX, 5060, caller, 5060, sip("SIP/2.0 200 OK", cid, "2 BYE"))))
    return sorted(pk, key=lambda p: p[0])


def write_pcap(path, pkts):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, fr in pkts:
            fh.write(struct.pack("<IIII", int(t), int(round((t % 1) * 1e6)), len(fr), len(fr)) + fr)


def write_pcapng(path, pkts):
    def block(btype, body):
        body += b"\x00" * (-len(body) % 4)
        n = len(body) + 12
        return struct.pack("<II", btype, n) + body + struct.pack("<I", n)
    with open(path, "wb") as fh:
        fh.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        fh.write(block(1, struct.pack("<HHI", 1, 0, 65535)))
        for t, fr in pkts:
            us = int(round(t * 1e6))
            fh.write(block(6, struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(fr), len(fr)) + fr))


class CheckerTests(unittest.TestCase):
    def run_on(self, pkts, ng=False, args=()):
        fd, path = tempfile.mkstemp(suffix=".pcapng" if ng else ".pcap")
        os.close(fd)
        self.addCleanup(os.remove, path)
        (write_pcapng if ng else write_pcap)(path, pkts)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = chk.main([path] + list(args))
        res = chk.analyse(path)
        return code, out.getvalue(), res

    def problems(self, res):
        return [f["text"] for c in res["calls"] for f in c["findings"] if f["severity"] == "problem"]

    def test_good_call_has_no_problems(self):
        code, out, res = self.run_on(call())
        self.assertEqual(code, 0, out)
        self.assertEqual(self.problems(res), [])
        c = res["calls"][0]
        self.assertEqual(len(c["streams"]), 2)
        self.assertIn("ended by caller", c["result"])
        self.assertIn("PCMU", out)

    def test_pcapng_reads_the_same(self):
        code, out, res = self.run_on(call(), ng=True)
        self.assertEqual(code, 0, out)
        self.assertEqual(len(res["calls"][0]["streams"]), 2)

    def test_nat_private_sdp_and_one_way_audio(self):
        code, out, res = self.run_on(call(caller=NAT_PUB, caller_sdp_ip="192.168.0.20", to_caller=False))
        self.assertEqual(code, 1)
        text = " ".join(self.problems(res))
        self.assertIn("private media address 192.168.0.20", text)
        self.assertIn("One-way audio", text)

    def test_failed_call_gets_a_hint(self):
        code, out, res = self.run_on(call(final="404 Not Found"))
        self.assertEqual(code, 1)
        self.assertIn("dial plan", " ".join(self.problems(res)))

    def test_missing_ack(self):
        code, out, res = self.run_on(call(acks=False))
        self.assertIn("no ACK seen", " ".join(self.problems(res)))

    def test_packet_loss(self):
        code, out, res = self.run_on(call(skip=(5, 6, 7)))
        self.assertIn("Packet loss 6.0%", " ".join(self.problems(res)))

    def test_no_rtp_at_all(self):
        code, out, res = self.run_on(call(to_caller=False, to_callee=False))
        self.assertIn("no RTP to either side", " ".join(self.problems(res)))

    def test_unanswered_invite(self):
        inv = sip("INVITE sip:200@example.test SIP/2.0", "c2", "1 INVITE", sdp(PHONE, 4000))
        code, out, res = self.run_on([(t, frame(PHONE, 5060, PBX, 5060, inv)) for t in (1.0, 1.5, 2.5)])
        self.assertIn("INVITE sent 3 times with no reply", " ".join(self.problems(res)))

    def test_json_output(self):
        code, out, res = self.run_on(call(), args=["--json"])
        self.assertIn('"calls"', out)

    def test_not_a_capture(self):
        fd, path = tempfile.mkstemp()
        os.write(fd, b"hello, this is not a capture file at all")
        os.close(fd)
        self.addCleanup(os.remove, path)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(chk.main([path]), 3)


if __name__ == "__main__":
    unittest.main()
