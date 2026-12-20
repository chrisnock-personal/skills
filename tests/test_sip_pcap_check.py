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


def sip(first, call_id, cseq, sdp=None, frm="<sip:100@example.test>", to="<sip:200@example.test>",
        tags=("a", "b")):
    body = sdp or ""
    lines = [first, "Via: SIP/2.0/UDP x;branch=z9hG4bK1", "From: %s;tag=%s" % (frm, tags[0]),
             "To: %s;tag=%s" % (to, tags[1]),
             "Call-ID: %s" % call_id, "CSeq: %s" % cseq, "Content-Length: %d" % len(body)]
    if sdp:
        lines.insert(5, "Content-Type: application/sdp")
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()


def sdp(ip, port, pts="0 101", proto="RTP/AVP"):
    return ("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d %s %s\r\n"
            "a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"
            % (ip, ip, port, proto, pts))


def rtp(t0, src, sport, dst, dport, n=50, ssrc=1, pt=0, skip=(), dscp=46, seqs=None):
    out = []
    for i in range(n):
        if i in skip:
            continue
        seq = seqs[i] if seqs else i
        pl = struct.pack(">BBHII", 0x80, pt, seq, i * 160, ssrc) + b"\xff" * 160
        out.append((t0 + i * 0.02, frame(src, sport, dst, dport, pl, dscp)))
    return out


def call(caller=PHONE, caller_sdp_ip=PHONE, to_caller=True, to_callee=True, skip=(), final=None,
         acks=True, rtp_port=4000, extra=()):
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
        pk += rtp(2.1, caller, rtp_port, PBX, 10000, ssrc=1, skip=skip)
    if to_caller:
        pk += rtp(2.1, PBX, 10000, caller, rtp_port, ssrc=2)
    pk += list(extra)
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

    def notes(self, res):
        return [f["text"] for c in res["calls"] for f in c["findings"] if f["severity"] == "note"]

    def test_nat_with_symmetric_rtp_is_only_a_note(self):
        # Phone behind NAT: private SDP, NAT rewrites the RTP port, the PBX latches onto it.
        code, out, res = self.run_on(call(caller=NAT_PUB, caller_sdp_ip="192.168.0.20", rtp_port=31000))
        self.assertEqual(code, 0, out)
        self.assertEqual(len(res["calls"][0]["streams"]), 2)
        self.assertIn("symmetric RTP", " ".join(self.notes(res)))

    def test_nat_without_latching_is_still_a_problem(self):
        # The PBX sends to the private SDP address, which can never arrive.
        back = rtp(2.1, PBX, 10000, "192.168.0.20", 4000, ssrc=2)
        code, out, res = self.run_on(call(caller=NAT_PUB, caller_sdp_ip="192.168.0.20", to_caller=False,
                                          extra=back))
        self.assertEqual(code, 1, out)
        self.assertIn("private media address 192.168.0.20", " ".join(self.problems(res)))

    def test_silent_side_is_named(self):
        code, out, res = self.run_on(call(to_caller=False))
        self.assertEqual(code, 1)
        text = " ".join(self.problems(res))
        self.assertIn("the callee sent no RTP from its SDP or SIP address (192.168.1.20)", text)
        self.assertNotIn("not matched to this call", text)

    def test_rtp_port_reuse_from_a_later_call_is_not_counted(self):
        # The same phone and RTP port are used by a later, working call. Its audio must not
        # count as the first call's callee audio (which would hide a silent callee).
        pk, cid = [], "reuse-1"
        pk += [(1.0, frame(PHONE, 5060, PBX, 5060, sip("INVITE sip:200@example.test SIP/2.0", cid,
                                                      "1 INVITE", sdp(PHONE, 4000)))),
               (2.0, frame(PBX, 5060, PHONE, 5060, sip("SIP/2.0 200 OK", cid, "1 INVITE", sdp(PBX, 10000)))),
               (2.05, frame(PHONE, 5060, PBX, 5060, sip("ACK sip:200@example.test SIP/2.0", cid, "1 ACK")))]
        pk += rtp(2.1, PHONE, 4000, PBX, 10000, ssrc=1)
        pk += [(4.0, frame(PHONE, 5060, PBX, 5060, sip("BYE sip:200@example.test SIP/2.0", cid, "2 BYE"))),
               (4.01, frame(PBX, 5060, PHONE, 5060, sip("SIP/2.0 200 OK", cid, "2 BYE")))]
        cid, t0 = "reuse-2", 104.0
        pk += [(t0, frame(PHONE, 5060, PBX, 5060, sip("INVITE sip:200@example.test SIP/2.0", cid,
                                                     "1 INVITE", sdp(PHONE, 4000)))),
               (t0 + 1, frame(PBX, 5060, PHONE, 5060, sip("SIP/2.0 200 OK", cid, "1 INVITE", sdp(PBX, 10000)))),
               (t0 + 1.05, frame(PHONE, 5060, PBX, 5060, sip("ACK sip:200@example.test SIP/2.0", cid, "1 ACK")))]
        pk += rtp(t0 + 1.1, PHONE, 4000, PBX, 10000, ssrc=3)
        pk += rtp(t0 + 1.1, PBX, 10000, PHONE, 4000, ssrc=4)
        code, out, res = self.run_on(sorted(pk, key=lambda p: p[0]))
        self.assertEqual(code, 1, out)
        self.assertIn("the callee sent no RTP from its SDP or SIP address (192.168.1.20)",
                      " ".join(self.problems(res)))

    def test_stray_media_list_skips_a_later_call(self):
        later = [(t + 100, fr.replace(b"call-1", b"call-2"))
                 for t, fr in call(to_callee=False, to_caller=True)]
        code, out, res = self.run_on(call(to_caller=False, extra=later))
        text = " ".join(self.problems(res))
        self.assertIn("leaves from another address", text)
        self.assertNotIn("not matched to this call", text)

    def test_media_from_another_address_is_listed(self):
        # A separate media server sends the callee's audio, to a port the caller never offered.
        stray = rtp(2.1, "192.168.1.99", 10000, PHONE, 4002, ssrc=3)
        code, out, res = self.run_on(call(to_caller=False, extra=stray))
        self.assertEqual(code, 1, out)
        text = " ".join(self.problems(res))
        self.assertIn("leaves from another address", text)
        self.assertIn("not matched to this call: 192.168.1.99:10000 -> 192.168.1.10:4002", text)

    def test_failed_call_gets_a_hint(self):
        code, out, res = self.run_on(call(final="404 Not Found"))
        self.assertEqual(code, 1)
        self.assertIn("Call failed: 404 Not Found. Likely cause: the dial plan", " ".join(self.problems(res)))

    def test_midcall_replies_that_keep_the_call_up(self):
        cid, a, b = "call-1", (PHONE, 5060, PBX, 5060), (PBX, 5060, PHONE, 5060)
        extra = [(3.0, frame(*a, sip("INVITE sip:200@example.test SIP/2.0", cid, "2 INVITE", sdp(PHONE, 4000)))),
                 (3.1, frame(*b, sip("SIP/2.0 488 Not Acceptable Here", cid, "2 INVITE"))),
                 (3.2, frame(*b, sip("SIP/2.0 487 Request Terminated", cid, "1 INVITE"))),  # forked branch
                 (4.02, frame(*b, sip("BYE sip:100@example.test SIP/2.0", cid, "1 BYE", tags=("b", "a")))),
                 (4.03, frame(*a, sip("SIP/2.0 481 Call/Transaction Does Not Exist", cid, "1 BYE",
                                      tags=("b", "a"))))]
        code, out, res = self.run_on(call(extra=extra))
        self.assertEqual(code, 0, out)
        notes = " ".join(self.notes(res))
        self.assertIn("re-INVITE rejected with 488", notes)
        self.assertIn("481 Call/Transaction Does Not Exist to BYE", notes)
        self.assertNotIn("487", notes)

    def test_reinvite_481_is_a_problem(self):
        cid = "call-1"
        extra = [(3.0, frame(PHONE, 5060, PBX, 5060, sip("INVITE sip:200@example.test SIP/2.0", cid, "2 INVITE"))),
                 (3.1, frame(PBX, 5060, PHONE, 5060, sip("SIP/2.0 481 Call Does Not Exist", cid, "2 INVITE")))]
        code, out, res = self.run_on(call(extra=extra))
        self.assertEqual(code, 1)
        self.assertIn("re-INVITE got 481", " ".join(self.problems(res)))

    def test_auth_challenge_is_part_of_setup(self):
        cid, a, b = "call-1", (PHONE, 5060, PBX, 5060), (PBX, 5060, PHONE, 5060)
        pk = [(0.5, frame(*a, sip("INVITE sip:200@example.test SIP/2.0", cid, "1 INVITE", sdp(PHONE, 4000)))),
              (0.6, frame(*b, sip("SIP/2.0 407 Proxy Authentication Required", cid, "1 INVITE"))),
              (1.0, frame(*a, sip("INVITE sip:200@example.test SIP/2.0", cid, "2 INVITE", sdp(PHONE, 4000)))),
              (2.0, frame(*b, sip("SIP/2.0 200 OK", cid, "2 INVITE", sdp(PBX, 10000)))),
              (2.05, frame(*a, sip("ACK sip:200@example.test SIP/2.0", cid, "2 ACK"))),
              (2.06, frame(*b, sip("SIP/2.0 200 OK", cid, "2 INVITE", sdp(PBX, 10000))))]
        pk += rtp(2.1, PHONE, 4000, PBX, 10000, ssrc=1) + rtp(2.1, PBX, 10000, PHONE, 4000, ssrc=2)
        code, out, res = self.run_on(sorted(pk, key=lambda p: p[0]))
        self.assertEqual(code, 0, out)
        self.assertIn("answered", res["calls"][0]["result"])

    def test_callee_bye_from_same_host_is_attributed_by_tag(self):
        cid = "call-1"
        pk = [p for p in call() if b"BYE" not in p[1]]
        pk += [(4.0, frame(PBX, 40000, PHONE, 5060, sip("BYE sip:100@example.test SIP/2.0", cid, "1 BYE",
                                                         tags=("b", "a"))))]
        code, out, res = self.run_on(sorted(pk, key=lambda p: p[0]))
        self.assertIn("ended by callee", res["calls"][0]["result"])

    def test_reordered_packet_at_sequence_wrap(self):
        seqs = [65520 + i for i in range(15)] + [0, 65535] + list(range(1, 34))
        pk = call(to_caller=False)
        pk += rtp(2.1, PBX, 10000, PHONE, 4000, ssrc=2, seqs=seqs)
        code, out, res = self.run_on(sorted(pk, key=lambda p: p[0]))
        self.assertEqual(code, 0, out)
        back = [s for s in res["streams"] if s["dst"].startswith(PHONE)][0]
        self.assertEqual(back["loss_pct"], 0.0)

    def test_duplicate_frames_are_dropped(self):
        pk = call()
        doubled = sorted(pk + [(t + 0.000005, fr) for t, fr in pk], key=lambda p: p[0])
        code, out, res = self.run_on(doubled)
        self.assertEqual(code, 0, out)
        self.assertEqual(res["duplicates"], len(pk))
        self.assertEqual([s["packets"] for s in res["calls"][0]["streams"]], [50, 50])
        self.assertIn("duplicate packet(s) dropped", out)

    def test_loopback_copies_with_different_checksums_are_dropped(self):
        # tcpdump -i any on loopback: the outgoing copy has no UDP checksum yet, the incoming one has.
        def with_csum(fr):
            b = bytearray(fr)
            b[14 + 20 + 6:14 + 20 + 8] = b"\x71\x3d"
            return bytes(b)
        pk = call()
        doubled = sorted(pk + [(t + 0.000157, with_csum(fr)) for t, fr in pk], key=lambda p: p[0])
        code, out, res = self.run_on(doubled)
        self.assertEqual(code, 0, out)
        self.assertEqual(res["duplicates"], len(pk))
        self.assertEqual([s["packets"] for s in res["calls"][0]["streams"]], [50, 50])

    def test_copies_differing_only_in_link_padding_are_dropped(self):
        # One copy of each frame carries 4 bytes of Ethernet padding after the IP packet.
        pk = call()
        doubled = sorted(pk + [(t + 0.000157, fr + b"\0\0\0\0") for t, fr in pk], key=lambda p: p[0])
        code, out, res = self.run_on(doubled)
        self.assertEqual(code, 0, out)
        self.assertEqual(res["duplicates"], len(pk))
        self.assertEqual([s["packets"] for s in res["calls"][0]["streams"]], [50, 50])

    def test_silent_callee_on_one_host_is_named(self):
        # Caller and callee both on 127.0.0.1; the callee answers but sends no audio.
        lo, cid = "127.0.0.1", "lo-1"
        pk = [(1.0, frame(lo, 5060, lo, 5070, sip("INVITE sip:1003@lo SIP/2.0", cid, "1 INVITE", sdp(lo, 10000)))),
              (1.5, frame(lo, 5070, lo, 5060, sip("SIP/2.0 200 OK", cid, "1 INVITE", sdp(lo, 12000)))),
              (1.6, frame(lo, 5060, lo, 5070, sip("ACK sip:1003@lo SIP/2.0", cid, "1 ACK")))]
        pk += rtp(2.0, lo, 10000, lo, 12000, ssrc=1)
        pk.append((4.0, frame(lo, 5070, lo, 5060, sip("BYE sip:100@lo SIP/2.0", cid, "2 BYE", tags=("b", "a")))))
        pk.append((4.01, frame(lo, 5060, lo, 5070, sip("SIP/2.0 200 OK", cid, "2 BYE", tags=("b", "a")))))
        code, out, res = self.run_on(pk)
        self.assertEqual(code, 1, out)
        self.assertIn("the callee sent no RTP from its SDP or SIP address", " ".join(self.problems(res)))

    def test_proxy_capture_sees_each_hop_once(self):
        proxy = "192.168.1.30"
        cid = "call-1"
        pk = [(1.0, frame(PHONE, 5060, proxy, 5060, sip("INVITE sip:200@example.test SIP/2.0", cid, "1 INVITE",
                                                         sdp(PHONE, 4000)))),
              (1.01, frame(proxy, 5060, PBX, 5060, sip("INVITE sip:200@example.test SIP/2.0", cid, "1 INVITE",
                                                        sdp(PHONE, 4000)))),
              (2.0, frame(PBX, 5060, proxy, 5060, sip("SIP/2.0 200 OK", cid, "1 INVITE", sdp(PBX, 10000)))),
              (2.01, frame(proxy, 5060, PHONE, 5060, sip("SIP/2.0 200 OK", cid, "1 INVITE", sdp(PBX, 10000))))]
        pk += rtp(2.1, PHONE, 4000, PBX, 10000, ssrc=1) + rtp(2.1, PBX, 10000, PHONE, 4000, ssrc=2)
        code, out, res = self.run_on(sorted(pk, key=lambda p: p[0]))
        self.assertNotIn("no ACK seen", " ".join(self.problems(res)))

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


def tcp_frame(src, sport, dst, dport, payload):
    seg = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 1, 0, 64, 6, 0,
                     ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed)
    return b"\x00" * 12 + b"\x08\x00" + ip + seg


class UncheckableCaptureTests(unittest.TestCase):
    """Issue #18: a capture the checker could not fully read must not exit 0."""

    def run_main(self, pkts, ng=False, mutate=None):
        fd, path = tempfile.mkstemp(suffix=".pcapng" if ng else ".pcap")
        os.close(fd)
        self.addCleanup(os.remove, path)
        (write_pcapng if ng else write_pcap)(path, pkts)
        if mutate:
            mutate(path)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = chk.main([path])
            except Exception as exc:  # a traceback is a failure here
                code = "raised %s" % type(exc).__name__
        return code

    def test_empty_capture_is_not_a_clean_result(self):
        self.assertEqual(self.run_main([]), 3)

    def test_sip_over_tcp_is_not_a_clean_result(self):
        inv = sip("INVITE sip:200@example.test SIP/2.0", "t1", "1 INVITE", sdp(PHONE, 4000))
        self.assertEqual(self.run_main([(1.0, tcp_frame(PHONE, 5060, PBX, 5060, inv))]), 3)

    def test_fragmented_invite_is_not_a_clean_result(self):
        inv = sip("INVITE sip:200@example.test SIP/2.0", "f1", "1 INVITE", sdp(PHONE, 4000))
        self.assertEqual(self.run_main([(1.0, frame(PHONE, 5060, PBX, 5060, inv, flags=0x2000))]), 3)

    def test_unanswered_invite_with_no_reply_for_32_seconds_is_a_problem(self):
        inv = sip("INVITE sip:200@example.test SIP/2.0", "u1", "1 INVITE", sdp(PHONE, 4000))
        pk = [(1.0, frame(PHONE, 5060, PBX, 5060, inv)), (41.0, frame(PHONE, 7, PBX, 7, b"x" * 20))]
        self.assertEqual(self.run_main(pk), 1)

    def test_unanswered_invite_in_a_short_capture_is_only_a_note(self):
        inv = sip("INVITE sip:200@example.test SIP/2.0", "u2", "1 INVITE", sdp(PHONE, 4000))
        pk = [(1.0, frame(PHONE, 5060, PBX, 5060, inv)), (5.0, frame(PHONE, 7, PBX, 7, b"x" * 20))]
        self.assertEqual(self.run_main(pk), 0)

    def test_truncated_pcap_is_rejected(self):
        good = [(1.0, frame(PHONE, 5060, PBX, 5060, sip("OPTIONS sip:x SIP/2.0", "p", "1 OPTIONS"))),
                (2.0, frame(PHONE, 7, PBX, 7, b"x" * 40))]
        self.assertEqual(self.run_main(good, mutate=lambda p: _cut(p, 10)), 3)

    def test_truncated_pcapng_is_rejected(self):
        good = [(1.0, frame(PHONE, 5060, PBX, 5060, sip("OPTIONS sip:x SIP/2.0", "n", "1 OPTIONS"))),
                (2.0, frame(PHONE, 7, PBX, 7, b"x" * 40))]
        self.assertEqual(self.run_main(good, ng=True, mutate=lambda p: _cut(p, 10)), 3)

    def test_pcapng_tsresol_option_without_value_is_exit_3(self):
        def ng_block(btype, body):
            n = 12 + len(body)
            return struct.pack("<II", btype, n) + body + struct.pack("<I", n)
        shb = ng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        idb = ng_block(1, struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HH", 9, 1))
        fd, path = tempfile.mkstemp(suffix=".pcapng")
        os.close(fd)
        self.addCleanup(os.remove, path)
        with open(path, "wb") as fh:
            fh.write(shb + idb)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(chk.main([path]), 3)


def _cut(path, n):
    with open(path, "rb") as fh:
        data = fh.read()
    with open(path, "wb") as fh:
        fh.write(data[:-n])


if __name__ == "__main__":
    unittest.main()
