"""Offline tests for skills/keypad-tone-troubleshooting/scripts/dtmf_check.py.

Captures are built in memory with example.com and documentation addresses
(192.0.2.x, 198.51.100.x) and written to a temporary directory.
"""
import contextlib
import importlib.util
import io
import json
import os
import socket
import struct
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "skills", "keypad-tone-troubleshooting", "scripts", "dtmf_check.py")
spec = importlib.util.spec_from_file_location("dtmf_check", SCRIPT)
chk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chk)

A_SIP = ("192.0.2.10", 5060)
A_MEDIA = ("192.0.2.10", 4000)
B_SIP = ("198.51.100.20", 5060)
B_MEDIA = ("198.51.100.20", 4002)
CALL = "call-1@example.com"


def ip_bytes(a):
    return socket.inet_aton(a)


def eth_udp(src, dst, payload, linktype=1):
    udp = struct.pack(">HHHH", src[1], dst[1], 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) \
        + ip_bytes(src[0]) + ip_bytes(dst[0])
    if linktype == 113:
        return b"\x00" * 14 + b"\x08\x00" + ip + udp
    return b"\x00" * 12 + b"\x08\x00" + ip + udp


def sip(first, cseq, sdp=None, ctype=None, body=None, call_id=CALL):
    payload = body if body is not None else (sdp or "")
    lines = [first, "Via: SIP/2.0/UDP x;branch=z9hG4bK1", "From: <sip:a@example.com>;tag=1",
             "To: <sip:b@example.com>;tag=2", "Call-ID: %s" % call_id, "CSeq: %s" % cseq]
    if sdp is not None:
        lines.append("Content-Type: application/sdp")
    elif ctype:
        lines.append("Content-Type: %s" % ctype)
    lines.append("Content-Length: %d" % len(payload))
    return ("\r\n".join(lines) + "\r\n\r\n" + payload).encode()


def sdp(media, pts_audio="0", te=None, port=None):
    ip, p = media
    fmts = pts_audio + (" %d" % te if te is not None else "")
    lines = ["v=0", "o=- 1 1 IN IP4 %s" % ip, "s=-", "c=IN IP4 %s" % ip, "t=0 0",
             "m=audio %d RTP/AVP %s" % (port if port is not None else p, fmts), "a=rtpmap:0 PCMU/8000"]
    if te is not None:
        lines.append("a=rtpmap:%d telephone-event/8000" % te)
    return "\r\n".join(lines) + "\r\n"


def rtp_event(pt, seq, ts, digit, end=False, dur=160, ssrc=0x1234):
    ev = "0123456789*#ABCD".index(digit)
    payload = struct.pack(">BBBBBBBBBBBB", 0x80, pt, seq >> 8, seq & 255,
                          (ts >> 24) & 255, (ts >> 16) & 255, (ts >> 8) & 255, ts & 255,
                          (ssrc >> 24) & 255, (ssrc >> 16) & 255, (ssrc >> 8) & 255, ssrc & 255)
    return payload + struct.pack(">BBH", ev, 0x80 | 10 if end else 10, dur)


def write_pcap(path, records, linktype=1):
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)]
    for ts, frame in records:
        sec, usec = int(ts), int(round((ts - int(ts)) * 1e6))
        out.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)
    with open(path, "wb") as fh:
        fh.write(b"".join(out))


def good_invite_and_answer(te_answer=101, t=0.0, offer_te=101):
    recs = [(t, eth_udp(A_SIP, B_SIP, sip("INVITE sip:b@example.com SIP/2.0", "1 INVITE",
                                          sdp(A_MEDIA, te=offer_te))))]
    recs.append((t + 0.1, eth_udp(B_SIP, A_SIP, sip("SIP/2.0 200 OK", "1 INVITE",
                                                    sdp(B_MEDIA, te=te_answer) if te_answer else
                                                    sdp(B_MEDIA)))))
    return recs


def run_check(records, linktype=1):
    d = tempfile.mkdtemp()
    path = os.path.join(d, "call.pcap")
    write_pcap(path, records, linktype)
    return chk.analyse(path)


def findings(result):
    return [f for c in result["calls"] for f in c["findings"]]


def problems(result):
    return [t for lvl, t in findings(result) if lvl == chk.PROBLEM]


class RtpDtmfTests(unittest.TestCase):
    def test_good_call_has_no_problems(self):
        recs = good_invite_and_answer()
        for i, seq in enumerate(range(1, 4)):
            recs.append((1.0 + i * 0.02, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, seq, 16000, "5", end=i == 2))))
        res = run_check(recs)
        self.assertEqual(problems(res), [])
        keys = res["calls"][0]["key_presses"]
        self.assertEqual([k["digit"] for k in keys], ["5"])
        self.assertEqual(keys[0]["method"], "RTP event")
        self.assertEqual(keys[0]["end_packets"], 1)

    def test_payload_type_mismatch_is_a_problem(self):
        recs = good_invite_and_answer(te_answer=96)  # answerer declares 96, caller sends 101
        recs.append((1.0, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "7", end=True))))
        probs = problems(run_check(recs))
        self.assertTrue(any("payload type mismatch" in p and "96" in p for p in probs), probs)

    def test_answer_that_drops_telephone_event_is_a_problem(self):
        recs = good_invite_and_answer(te_answer=None)
        probs = problems(run_check(recs))
        self.assertTrue(any("answer removed telephone-event" in p for p in probs), probs)

    def test_key_without_end_packet_is_truncated(self):
        recs = good_invite_and_answer()
        recs.append((1.0, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "9", end=False))))
        probs = problems(run_check(recs))
        self.assertTrue(any("no end-of-event" in p and "9" in p for p in probs), probs)

    def test_duplicate_rtp_packet_is_a_note_not_a_problem(self):
        recs = good_invite_and_answer()
        pkt = eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "1"))
        recs.append((1.0, pkt))
        # A retransmitted copy 0.5 s later is kept (only copies within 50 ms are loopback).
        recs.append((1.5, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "1"))))
        recs.append((1.52, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 2, 16000, "1", end=True))))
        res = run_check(recs)
        self.assertEqual(problems(res), [])
        self.assertTrue(any("duplicate RTP" in t for lvl, t in findings(res) if lvl == chk.NOTE))

    def test_only_one_end_packet_is_noted(self):
        recs = good_invite_and_answer()
        recs.append((1.0, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "4", end=True))))
        recs.append((1.02, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 2, 16000, "4", end=False))))
        res = run_check(recs)
        self.assertEqual(problems(res), [])
        self.assertTrue(any("1-2 end-of-event" in t for lvl, t in findings(res) if lvl == chk.NOTE))

    def test_repeat_within_window_is_possible_double_count(self):
        recs = good_invite_and_answer()
        recs.append((1.0, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "2", end=True))))
        recs.append((1.08, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 5, 17280, "2", end=True))))
        res = run_check(recs)
        self.assertTrue(any("possible double count" in t for lvl, t in findings(res) if lvl == chk.NOTE))

    def test_no_telephone_event_anywhere_is_an_in_band_note(self):
        recs = [(0.0, eth_udp(A_SIP, B_SIP, sip("INVITE sip:b@example.com SIP/2.0", "1 INVITE",
                                                sdp(A_MEDIA))))]
        res = run_check(recs)
        self.assertEqual(problems(res), [])
        self.assertTrue(any("in-band" in t for lvl, t in findings(res)))


class SipInfoTests(unittest.TestCase):
    def info(self, cseq, digit, t):
        body = "Signal=%s\r\nDuration=160\r\n" % digit
        return [(t, eth_udp(A_SIP, B_SIP, sip("INFO sip:b@example.com SIP/2.0", "%d INFO" % cseq,
                                              body=body, ctype="application/dtmf-relay"))),
                (t + 0.05, eth_udp(B_SIP, A_SIP, sip("SIP/2.0 200 OK", "%d INFO" % cseq)))]

    def test_info_answered_is_a_key_press_without_problem(self):
        recs = self.info(2, "3", 1.0)
        res = run_check(recs)
        self.assertEqual(problems(res), [])
        self.assertEqual(res["calls"][0]["key_presses"][0]["method"], "SIP INFO")
        self.assertEqual(res["calls"][0]["key_presses"][0]["digit"], "3")

    def test_info_without_reply_is_a_lost_key_press(self):
        recs = [(1.0, eth_udp(A_SIP, B_SIP, sip("INFO sip:b@example.com SIP/2.0", "2 INFO",
                                                body="Signal=8\r\n", ctype="application/dtmf-relay")))]
        probs = problems(run_check(recs))
        self.assertTrue(any("got no reply" in p and "8" in p for p in probs), probs)

    def test_info_rejected_with_415_is_a_problem_with_hint(self):
        recs = [(1.0, eth_udp(A_SIP, B_SIP, sip("INFO sip:b@example.com SIP/2.0", "2 INFO",
                                                body="Signal=8\r\n", ctype="application/dtmf-relay"))),
                (1.1, eth_udp(B_SIP, A_SIP, sip("SIP/2.0 415 Unsupported Media Type", "2 INFO")))]
        probs = problems(run_check(recs))
        self.assertTrue(any("415" in p and "DTMF mode" in p for p in probs), probs)

    def test_application_dtmf_body_is_read(self):
        recs = [(1.0, eth_udp(A_SIP, B_SIP, sip("INFO sip:b@example.com SIP/2.0", "2 INFO",
                                                body="#\r\n", ctype="application/dtmf")))]
        res = run_check(recs)
        self.assertEqual(res["calls"][0]["key_presses"][0]["digit"], "#")

    def test_mixed_methods_is_noted(self):
        recs = good_invite_and_answer()
        recs.append((1.0, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "5", end=True))))
        recs += self.info(3, "6", 2.0)
        res = run_check(recs)
        self.assertTrue(any("both RTP events and SIP INFO" in t for lvl, t in findings(res) if lvl == chk.NOTE))


class CaptureTests(unittest.TestCase):
    def test_loopback_copies_are_counted_once(self):
        recs = good_invite_and_answer()
        pkt = eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "5", end=True))
        recs += [(1.0, pkt), (1.0, pkt)]  # tcpdump -i any copy
        res = run_check(recs)
        self.assertEqual(len(res["calls"][0]["key_presses"]), 1)

    def test_linux_cooked_capture_is_read(self):
        recs = [(t, _sll(f)) for t, f in good_invite_and_answer()]
        recs.append((1.0, _sll(eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "5", end=True)))))
        d = tempfile.mkdtemp()
        path = os.path.join(d, "sll.pcap")
        write_pcap(path, recs, linktype=113)
        res = chk.analyse(path)
        self.assertEqual(len(res["calls"][0]["key_presses"]), 1)

    def test_linux_cooked_v2_capture_is_read(self):
        # SLL2 (link type 276, newer tcpdump -i any): 20-byte header, protocol first.
        recs = [(t, b"\x08\x00" + b"\x00" * 18 + f[14:]) for t, f in good_invite_and_answer()]
        recs.append((1.0, b"\x08\x00" + b"\x00" * 18 +
                     eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "5", end=True))[14:]))
        d = tempfile.mkdtemp()
        path = os.path.join(d, "sll2.pcap")
        write_pcap(path, recs, linktype=276)
        res = chk.analyse(path)
        self.assertEqual(len(res["calls"][0]["key_presses"]), 1)
        self.assertEqual(problems(res), [])

    def test_not_a_capture_exits_3(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "junk.pcap")
        with open(path, "wb") as fh:
            fh.write(b"this is not a capture file at all")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(chk.main([path]), 3)

    def test_json_output_parses_and_exit_code_is_1_on_problem(self):
        recs = good_invite_and_answer(te_answer=96)
        recs.append((1.0, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "7", end=True))))
        d = tempfile.mkdtemp()
        path = os.path.join(d, "c.pcap")
        write_pcap(path, recs)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = chk.main([path, "--json"])
        self.assertEqual(code, 1)
        data = json.loads(out.getvalue())
        self.assertEqual(data["calls"][0]["call_id"], CALL)

    def test_unnegotiated_telephone_event_pt_is_a_problem(self):
        recs = good_invite_and_answer(te_answer=None, offer_te=None)
        recs.append((1.0, eth_udp(A_MEDIA, B_MEDIA, rtp_event(96, 1, 16000, "9", end=True))))
        res = run_check(recs)
        self.assertEqual([k["digit"] for k in res["calls"][0]["key_presses"]], ["9"])
        probs = problems(res)
        self.assertTrue(any("PT 96" in t and "declared no telephone-event" in t for t in probs), probs)

    def test_clean_capture_exits_0(self):
        recs = good_invite_and_answer()
        recs.append((1.0, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "5", end=True))))
        d = tempfile.mkdtemp()
        path = os.path.join(d, "ok.pcap")
        write_pcap(path, recs)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(chk.main([path]), 0)


    def test_big_endian_pcapng_reads_the_same(self):
        recs = good_invite_and_answer()
        recs.append((1.0, eth_udp(A_MEDIA, B_MEDIA, rtp_event(101, 1, 16000, "5", end=True))))
        d = tempfile.mkdtemp()
        le_path = os.path.join(d, "le.pcapng")
        be_path = os.path.join(d, "be.pcapng")
        _write_pcapng(le_path, recs, endian="<")
        _write_pcapng(be_path, recs, endian=">")
        le_res = chk.analyse(le_path)
        be_res = chk.analyse(be_path)
        self.assertEqual(be_res["sip_messages"], le_res["sip_messages"])
        self.assertEqual(len(be_res["calls"]), 1)
        self.assertEqual([k["digit"] for k in be_res["calls"][0]["key_presses"]], ["5"])


class UncheckableCaptureTests(unittest.TestCase):
    """A capture that was not really checked must not exit 0 (clean)."""

    def exit_code(self, write):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "call.pcap")
        write(path)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return chk.main([path])

    def test_empty_capture_is_not_a_clean_result(self):
        self.assertEqual(self.exit_code(lambda p: write_pcap(p, [])), 3)

    def test_fragmented_invite_is_not_a_clean_result(self):
        frame = bytearray(eth_udp(A_SIP, B_SIP, sip("INVITE sip:b@example.com SIP/2.0", "1 INVITE",
                                                    sdp(A_MEDIA, te=101))))
        frame[20:22] = b"\x20\x00"  # IPv4 flags: more fragments
        self.assertEqual(self.exit_code(lambda p: write_pcap(p, [(0.0, bytes(frame))])), 3)

    def test_sip_over_tcp_is_not_a_clean_result(self):
        payload = sip("INVITE sip:b@example.com SIP/2.0", "1 INVITE", sdp(A_MEDIA, te=101))
        tcp = struct.pack(">HHIIBBHHH", A_SIP[1], B_SIP[1], 0, 0, 0x50, 0x18, 65535, 0, 0) + payload
        ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0) \
            + ip_bytes(A_SIP[0]) + ip_bytes(B_SIP[0])
        frame = b"\x00" * 12 + b"\x08\x00" + ip + tcp
        self.assertEqual(self.exit_code(lambda p: write_pcap(p, [(0.0, frame)])), 3)

    def test_truncated_tsresol_option_is_exit_3_not_a_crash(self):
        shb = _ng_block("<", 0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        idb = _ng_block("<", 0x00000001, struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HH", 9, 1))
        d = tempfile.mkdtemp()
        path = os.path.join(d, "call.pcapng")
        with open(path, "wb") as fh:
            fh.write(shb + idb)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(chk.main([path]), 3)


class DigitLineTests(unittest.TestCase):
    def test_signal_with_line_break_is_not_a_digit(self):
        msg = {"ctype": "application/dtmf-relay", "body": "Signal=\nDuration=160\r\n"}
        self.assertIsNone(chk.sip_dtmf_digit(msg))


def _ng_block(e, btype, body):
    blen = 12 + len(body)
    return struct.pack(e + "II", btype, blen) + body + struct.pack(e + "I", blen)


def _write_pcapng(path, records, endian="<", linktype=1):
    shb = _ng_block(endian, 0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _ng_block(endian, 0x00000001, struct.pack(endian + "HHI", linktype, 0, 65535))
    blocks = [shb, idb]
    for ts, frame in records:
        usec = int(round(ts * 1e6))
        pad = b"\x00" * (-len(frame) % 4)
        body = struct.pack(endian + "IIIII", 0, usec >> 32, usec & 0xFFFFFFFF, len(frame), len(frame)) + frame + pad
        blocks.append(_ng_block(endian, 0x00000006, body))
    with open(path, "wb") as fh:
        fh.write(b"".join(blocks))


def _sll(frame):
    # Replace the 14-byte Ethernet header with a 16-byte Linux cooked header.
    return b"\x00" * 14 + b"\x08\x00" + frame[14:]


if __name__ == "__main__":
    unittest.main()
