"""Offline tests for skills/voice-ready-network-audit. All captures are built in code (192.0.2.x)."""
import contextlib
import io
import os
import shutil
import socket
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..", "skills", "voice-ready-network-audit")
SCRIPTS = os.path.join(SKILL, "scripts")
sys.path.insert(0, SCRIPTS)

import audit  # noqa: E402
import capture  # noqa: E402
import configs  # noqa: E402
import rtp_quality  # noqa: E402
import sip_alg  # noqa: E402

NEAR, FAR = "192.0.2.10", "192.0.2.20"


# ---- builders -------------------------------------------------------------

def udp_frame(src, dst, sport, dport, payload, dscp=0, vlan=None):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, dscp << 2, 20 + len(udp), 0, 0, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst)) + udp
    if vlan is None:
        eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    else:
        eth = b"\x00" * 12 + struct.pack("!HHH", 0x8100, vlan, 0x0800)
    return eth + ip


def rtp(ssrc, seq, ts, marker=0, pt=0, size=160):
    return struct.pack("!BBHII", 0x80, (marker << 7) | pt, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc) + b"\x00" * size


def write_pcap(path, records):
    """records: (time in seconds, frame bytes)."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for t, frame in records:
        sec = int(t)
        out.append(struct.pack("<IIII", sec, int((t - sec) * 1e6), len(frame), len(frame)) + frame)
    with open(path, "wb") as fh:
        fh.write(b"".join(out))
    return path


SDP = ("v=0\r\no=- 1 1 IN IP4 {c}\r\ns=-\r\nc=IN IP4 {c}\r\nt=0 0\r\n"
       "m=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n")


def invite(extra_vias=(), contact="192.0.2.10", c_addr="192.0.2.10", ua=True, cl=None, body=None,
           via_bottom=";branch=z9hG4bK1", call_id="call-1@192.0.2.10"):
    body = SDP.format(c=c_addr) if body is None else body
    length = len(body.encode()) if cl is None else cl
    lines = ["INVITE sip:bob@example.com SIP/2.0"]
    lines += ["Via: " + v for v in extra_vias]
    lines += ["Via: SIP/2.0/UDP 192.0.2.10:5060" + via_bottom,
             "From: <sip:alice@example.com>;tag=1", "To: <sip:bob@example.com>",
             "Call-ID: " + call_id, "CSeq: 1 INVITE", "Contact: <sip:alice@%s:5060>" % contact]
    if ua:
        lines.append("User-Agent: example-phone 1.0")
    lines += ["Content-Type: application/sdp", "Content-Length: %d" % length, "", body]
    return "\r\n".join(lines)


def sip_frame(text, dscp=24, src=NEAR, dst=FAR):
    return udp_frame(src, dst, 5060, 5060, text.encode(), dscp=dscp)


def rtp_run(ssrc, n, t0=0.0, seq0=1000, ts0=0, dscp=46, src=NEAR, dst=FAR, step=0.02,
            skip=(), dup=(), vlan=None, jitter=None, markers=()):
    recs = []
    for i in range(n):
        if i in skip:
            continue
        t = t0 + i * step + (jitter(i) if jitter else 0.0)
        frame = udp_frame(src, dst, 4000, 4002, rtp(ssrc, seq0 + i, ts0 + 160 * i,
                                                    marker=1 if i in markers else 0),
                          dscp=dscp, vlan=vlan)
        recs.append((t, frame))
        if i in dup:
            recs.append((t + 0.0001, frame))
    return recs


def stream_pkts(n, **kw):
    """Stream as the analyser sees it: dicts with t, seq, ts, marker."""
    seq0, ts0 = kw.pop("seq0", 0), kw.pop("ts0", 0)
    skip, dup, jit = set(kw.pop("skip", ())), set(kw.pop("dup", ())), kw.pop("jitter", None)
    markers = set(kw.pop("markers", ()))
    pt = kw.pop("pt", 0)
    out = []
    for i in range(n):
        if i in skip:
            continue
        out.append({"t": i * 0.02 + (jit(i) if jit else 0.0), "seq": (seq0 + i) & 0xFFFF,
                    "ts": (ts0 + 160 * i) & 0xFFFFFFFF, "marker": 1 if i in markers else 0, "pt": pt})
        if i in dup:
            out.append(dict(out[-1], t=out[-1]["t"] + 0.0001))
    return out


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            code = audit.main(list(args))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def path(self, name):
        return os.path.join(self.dir, name)


# ---- capture reading and DSCP ---------------------------------------------

class CaptureReading(Base):
    def test_dscp_per_direction_and_class(self):
        recs = rtp_run(0x1111, 60) + [(0.5, sip_frame(invite(), dscp=24))]
        p = write_pcap(self.path("a.pcap"), sorted(recs))
        packets, info = capture.read_capture(p)
        s = capture.summarise(packets)
        self.assertEqual(s["audio"]["%s -> %s" % (NEAR, FAR)], {46: 60})
        self.assertEqual(s["signalling"]["%s -> %s" % (NEAR, FAR)], {24: 1})
        self.assertEqual(info["frames"], 61)

    def test_vlan_tag_is_read(self):
        p = write_pcap(self.path("v.pcap"), rtp_run(0x2, 60, vlan=20))
        s = capture.summarise(capture.read_capture(p)[0])
        self.assertEqual({e["vlan"] for v in s["rtp"].values() for e in v}, {20})

    def test_rtcp_is_not_taken_for_rtp(self):
        rtcp = udp_frame(NEAR, FAR, 4001, 4003, bytes([0x80, 200]) + b"\x00" * 30)
        s = capture.summarise(capture.read_capture(write_pcap(self.path("c.pcap"), [(0, rtcp)]))[0])
        self.assertEqual(s["rtp_count"], 0)

    def test_pcapng_is_refused(self):
        p = self.path("x.pcapng")
        with open(p, "wb") as fh:
            fh.write(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
        with self.assertRaises(capture.CaptureError):
            capture.read_capture(p)

    def test_truncated_capture_does_not_crash(self):
        p = write_pcap(self.path("t.pcap"), rtp_run(0x3, 10))
        with open(p, "rb") as fh:
            data = fh.read()
        with open(p, "wb") as fh:
            fh.write(data[:-30])
        packets, info = capture.read_capture(p)
        self.assertGreaterEqual(info["skipped"]["truncated"], 0)
        self.assertGreater(len(packets), 0)


# ---- RTP loss and jitter --------------------------------------------------

class RtpQuality(unittest.TestCase):
    def test_clean_stream_is_fine_with_zero_jitter(self):
        r = rtp_quality.analyse(stream_pkts(200))
        self.assertEqual(r["verdict"], "fine")
        self.assertEqual(r["lost"], 0)
        self.assertEqual(r["jitter_ms"], 0.0)

    def test_loss_is_counted_and_flagged(self):
        r = rtp_quality.analyse(stream_pkts(200, skip=range(0, 200, 10)))
        self.assertEqual(r["verdict"], "needs work")
        self.assertAlmostEqual(r["loss_pct"], 10.0, delta=0.6)

    def test_sequence_wrap_is_not_loss(self):
        r = rtp_quality.analyse(stream_pkts(200, seq0=65500))
        self.assertEqual(r["lost"], 0)
        self.assertEqual(r["expected"], 200)
        self.assertEqual(r["verdict"], "fine")

    def test_duplicates_are_not_loss(self):
        r = rtp_quality.analyse(stream_pkts(200, dup=range(0, 200, 20)))
        self.assertEqual(r["duplicates"], 10)
        self.assertEqual(r["lost"], 0)
        self.assertEqual(r["verdict"], "fine")

    def test_reordering_is_not_loss_and_stays_out_of_jitter(self):
        pkts = stream_pkts(200)
        for i in range(0, 198, 10):
            pkts[i], pkts[i + 1] = pkts[i + 1], pkts[i]
        r = rtp_quality.analyse(pkts)
        self.assertGreater(r["reordered"], 0)
        self.assertEqual(r["lost"], 0)
        self.assertEqual(r["jitter_ms"], 0.0)

    def test_jitter_over_limit_needs_work(self):
        # Arrival alternates 50 ms early and late, so every step adds 50 ms of delay change.
        r = rtp_quality.analyse(stream_pkts(300, jitter=lambda i: 0.05 if i % 2 else 0.0))
        self.assertEqual(r["verdict"], "needs work")
        self.assertGreater(r["jitter_ms"], 30)

    def test_talk_spurt_after_silence_is_not_jitter(self):
        # 100 packets, 50 silent steps (no packets, seq contiguous, ts jumps), then a marker packet.
        pkts = []
        for i in range(100):
            pkts.append({"t": i * 0.02, "seq": i, "ts": 160 * i, "marker": 0})
        for j in range(100, 200):
            pkts.append({"t": j * 0.02 + 1.0, "seq": j, "ts": 160 * (j + 50),
                         "marker": 1 if j == 100 else 0})
        r = rtp_quality.analyse(pkts)
        self.assertEqual(r["dtx_resets"], 1)
        self.assertEqual(r["verdict"], "fine")
        self.assertEqual(r["jitter_ms"], 0.0)

    def test_long_keypress_is_not_jitter(self):
        # 200 packets of voice (type 0). Packets 100 to 119 are a 400 ms RFC 4733 keypress:
        # type 101, the timestamp held at the press, arriving every 20 ms.
        pkts = stream_pkts(200)
        press_ts = pkts[99]["ts"]
        for i in range(100, 120):
            pkts[i] = dict(pkts[i], pt=101, ts=press_ts)
        r = rtp_quality.analyse(pkts)
        self.assertEqual(r["event_packets"], 20)
        self.assertEqual(r["lost"], 0)
        self.assertEqual(r["jitter_ms"], 0.0)
        self.assertEqual(r["verdict"], "fine")

    def test_keypress_loss_is_still_counted(self):
        pkts = stream_pkts(200)
        for i in range(100, 120):
            pkts[i] = dict(pkts[i], pt=101, ts=pkts[99]["ts"])
        pkts = [p for i, p in enumerate(pkts) if not 105 <= i < 115]  # 10 of the 200 keypress packets lost
        r = rtp_quality.analyse(pkts)
        self.assertEqual(r["lost"], 10)
        self.assertEqual(r["verdict"], "needs work")

    def test_short_stream_is_not_checked(self):
        r = rtp_quality.analyse(stream_pkts(20))
        self.assertEqual(r["verdict"], "not checked")

    def test_sequence_jump_restarts_and_is_not_checked(self):
        pkts = stream_pkts(100)
        for p in pkts[50:]:
            p["seq"] = (p["seq"] + 30000) & 0xFFFF
        self.assertEqual(rtp_quality.analyse(pkts)["verdict"], "not checked")


# ---- SIP ALG --------------------------------------------------------------

class SipAlg(unittest.TestCase):
    def test_identical_is_fine(self):
        self.assertEqual(sip_alg.compare(invite(), invite())["verdict"], "fine")

    def test_normal_proxy_adds_via_and_rport_is_fine(self):
        recv = invite(extra_vias=["SIP/2.0/UDP 198.51.100.1:5060;branch=z9hG4bKp"],
                      via_bottom=";branch=z9hG4bK1;received=198.51.100.7;rport=5061")
        res = sip_alg.compare(invite(), recv)
        self.assertEqual(res["verdict"], "fine")
        self.assertTrue(res["normal"])

    def test_contact_and_sdp_rewritten_is_not_a_false_alarm(self):
        recv = invite(contact="198.51.100.7", c_addr="198.51.100.7")
        res = sip_alg.compare(invite(), recv)
        self.assertEqual(res["verdict"], "could not be checked")
        self.assertTrue(res["note"])
        self.assertTrue(any("Contact changed" in c for c in res["changed"]))

    def test_content_length_mismatch_needs_work(self):
        recv = invite(contact="198.51.100.7", cl=999)
        res = sip_alg.compare(invite(), recv)
        self.assertEqual(res["verdict"], "needs work")
        self.assertIn("Content-Length", res["needs"][0])

    def test_removed_header_needs_work(self):
        recv = invite(ua=False)
        self.assertEqual(sip_alg.compare(invite(), recv)["verdict"], "needs work")

    def test_compact_header_names_are_read(self):
        text = "INVITE sip:a SIP/2.0\r\nv: SIP/2.0/UDP 192.0.2.10;branch=z9hG4bK1\r\nm: <sip:x@192.0.2.10>\r\n\r\n"
        msg = sip_alg.parse(text)
        self.assertEqual(sip_alg._values(msg, "via"), ["SIP/2.0/UDP 192.0.2.10;branch=z9hG4bK1"])
        self.assertEqual(sip_alg._values(msg, "contact"), ["<sip:x@192.0.2.10>"])


# ---- configs --------------------------------------------------------------

NFT = """table inet voice {
  ct helper set "sip" { }
  chain forward { type filter hook forward priority 0; ip dscp set ef; }
}
net.netfilter.nf_conntrack_udp_timeout = 30
vlan id 20
"""
IOS = """interface GigabitEthernet0/1
 switchport voice vlan 20
 service-policy input VOICE
policy-map VOICE
 class RTP
  set dscp ef
ip inspect name FW sip
ip inspect udp idle-time 30
"""
ROS = """/ip firewall service-port set sip disabled=no
/ip firewall connection tracking set udp-timeout=10s udp-stream-timeout=3m
/ip firewall mangle add chain=prerouting action=change-dscp new-dscp=46 protocol=udp
/interface vlan add vlan-id=20 interface=ether1 name=voice
"""


class Configs(unittest.TestCase):
    def test_three_families_are_recognised(self):
        self.assertEqual(configs.detect(NFT), "nftables")
        self.assertEqual(configs.detect(IOS), "ios")
        self.assertEqual(configs.detect(ROS), "routeros")
        self.assertIsNone(configs.detect("hello world"))

    def test_nftables_settings(self):
        fam, st = configs.read(NFT)
        self.assertEqual(st["sip_alg"][0], "on")
        self.assertEqual(st["udp_timeout_s"][0], 30)
        self.assertEqual(st["dscp"], ["ef"])
        self.assertEqual(st["vlan"], ["20"])

    def test_ios_settings(self):
        fam, st = configs.read(IOS)
        self.assertEqual(st["sip_alg"][0], "on")
        self.assertEqual(st["udp_timeout_s"][0], 30)
        self.assertIn("ef", st["dscp"])

    def test_routeros_settings(self):
        fam, st = configs.read(ROS)
        self.assertEqual(st["sip_alg"][0], "on")
        self.assertEqual(st["udp_timeout_s"][0], 10)
        self.assertEqual(st["dscp"], ["46"])

    def test_routeros_helper_disabled_is_off(self):
        _, st = configs.read(ROS.replace("disabled=no", "disabled=yes"))
        self.assertEqual(st["sip_alg"][0], "off")

    def test_durations(self):
        self.assertEqual(configs.duration_s("1m30s"), 90)
        self.assertEqual(configs.duration_s("3m"), 180)
        self.assertEqual(configs.duration_s("45"), 45)
        self.assertIsNone(configs.duration_s("soon"))

    def test_unknown_family_is_not_guessed(self):
        self.assertEqual(configs.read("hello")[0], None)


# ---- CLI, verdicts and exit codes -----------------------------------------

class Cli(Base):
    def good_near(self):
        recs = rtp_run(0x1111, 200, vlan=20)
        return write_pcap(self.path("near.pcap"), sorted(recs + [(0.0, sip_frame(invite(), dscp=24))]))

    def test_clean_inputs_exit_zero(self):
        code, out = run("--near", self.good_near(), "--sip-sent", self._w("s.txt", invite()),
                        "--sip-recv", self._w("r.txt", invite()), "--voice-vlan", "20")
        self.assertEqual(code, 0, out)
        self.assertIn("0 needs work, 0 could not be checked", out)

    def _w(self, name, text):
        p = self.path(name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def test_marking_lost_on_one_side_is_needs_work(self):
        near = write_pcap(self.path("n.pcap"), rtp_run(0x77, 100, dscp=46))
        far = write_pcap(self.path("f.pcap"), rtp_run(0x77, 100, dscp=0, src=NEAR, dst=FAR))
        code, out = run("--near", near, "--far", far)
        self.assertEqual(code, 1)
        self.assertIn("EF lost on 1 of 1 stream(s)", out)

    def test_marking_kept_across_both_captures_is_fine(self):
        near = write_pcap(self.path("n.pcap"), rtp_run(0x77, 100, dscp=46))
        far = write_pcap(self.path("f.pcap"), rtp_run(0x77, 100, dscp=46))
        _, out = run("--near", near, "--far", far)
        self.assertIn("EF kept on all 1 common stream(s)", out)

    def test_best_effort_audio_needs_work(self):
        p = write_pcap(self.path("be.pcap"), rtp_run(0x9, 100, dscp=0))
        code, out = run("--near", p)
        self.assertEqual(code, 1)
        self.assertIn("not marked as expected", out)

    def test_no_rtp_is_not_checked_never_fine(self):
        p = write_pcap(self.path("empty.pcap"), [(0.0, udp_frame(NEAR, FAR, 1, 2, b"hello"))])
        code, out = run("--near", p)
        self.assertIn("no audio packets found", out)
        self.assertIn("no RTP streams found", out)
        self.assertEqual(code, 3)

    def test_sip_alg_on_router_config_needs_work(self):
        cfg = self._w("nft.conf", NFT)
        code, out = run("--config", cfg, "--keepalive", "20")
        self.assertEqual(code, 1)
        self.assertIn("SIP helper on", out)

    def test_nat_timeout_shorter_than_keepalive_needs_work(self):
        cfg = self._w("ios.conf", IOS)
        code, out = run("--config", cfg, "--keepalive", "60")
        self.assertIn("shorter than the 60s keepalive", out)
        self.assertEqual(code, 1)

    def test_nat_timeout_without_interval_is_not_checked(self):
        cfg = self._w("ros.conf", ROS.replace("disabled=no", "disabled=yes"))
        code, out = run("--config", cfg)
        self.assertIn("no --keepalive or --register given", out)
        self.assertEqual(code, 3)

    def test_helper_off_and_timeout_ok_is_fine(self):
        cfg = self._w("ros2.conf", ROS.replace("disabled=no", "disabled=yes").replace("udp-timeout=10s", "udp-timeout=2m"))
        _, out = run("--config", cfg, "--keepalive", "30", "--voice-vlan", "20")
        self.assertIn("SIP helper off", out)
        self.assertIn("UDP timeout 120s, not shorter than the 30s keepalive", out)

    def test_untagged_audio_beside_tagged_audio_is_needs_work(self):
        tagged = rtp_run(0x2001, 100, vlan=100)
        untagged = rtp_run(0x2002, 100, vlan=None)
        pcap = write_pcap(self.path("mixed.pcap"), sorted(tagged + untagged + [(0.0, sip_frame(invite(), dscp=24))]))
        code, out = run("--near", pcap, "--voice-vlan", "100")
        self.assertEqual(code, 1, out)
        self.assertIn("100 audio packet(s) carry no VLAN tag", out)
        self.assertNotIn("all audio on VLAN 100", out)

    def test_all_tagged_audio_on_the_voice_vlan_is_fine(self):
        pcap = write_pcap(self.path("all.pcap"), sorted(rtp_run(0x2003, 100, vlan=100) + [(0.0, sip_frame(invite(), dscp=24))]))
        _, out = run("--near", pcap, "--voice-vlan", "100")
        self.assertIn("all audio on VLAN 100", out)

    def test_wrong_voice_vlan_needs_work(self):
        code, out = run("--near", self.good_near(), "--voice-vlan", "30")
        self.assertEqual(code, 1)
        self.assertIn("audio seen on VLAN(s) 20", out)

    def test_sip_alg_from_a_capture_pair(self):
        near = write_pcap(self.path("sn.pcap"), [(0.0, sip_frame(invite(), dscp=24))])
        far = write_pcap(self.path("sf.pcap"), [(0.0, sip_frame(invite(contact="203.0.113.9", c_addr="203.0.113.9"),
                                                              dscp=24, src=NEAR, dst=FAR))])
        _, out = run("--near", near, "--far", far)
        self.assertIn("SIP ALG rewriting, near vs far", out)
        self.assertIn("could not be checked", out)

    def test_no_inputs_is_wrong_use(self):
        self.assertEqual(run()[0], 2)

    def test_sent_without_recv_is_wrong_use(self):
        self.assertEqual(run("--sip-sent", self._w("only.txt", invite()))[0], 2)

    def test_bad_vlan_is_wrong_use(self):
        self.assertEqual(run("--near", self.good_near(), "--voice-vlan", "5000")[0], 2)

    def test_output_never_overwrites(self):
        out = self.path("report.md")
        with open(out, "w") as fh:
            fh.write("keep me")
        self.assertEqual(run("--near", self.good_near(), "-o", out)[0], 2)
        with open(out) as fh:
            self.assertEqual(fh.read(), "keep me")

    def test_output_file_written_once(self):
        out = self.path("new.md")
        run("--near", self.good_near(), "-o", out)
        with open(out) as fh:
            self.assertIn("Voice-ready network audit", fh.read())

    def test_unreadable_capture_is_not_checked(self):
        p = self.path("bad.pcapng")
        with open(p, "wb") as fh:
            fh.write(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
        code, out = run("--near", p)
        self.assertEqual(code, 3)
        self.assertIn("pcapng", out)

    def test_json_output(self):
        import json
        code, out = run("--near", self.good_near(), "--json")
        data = json.loads(out)
        self.assertIn("items", data)
        self.assertEqual(data["exit"], code)


# ---- review points on PR #45 (one test per point, numbered as in the review) -------

def sip_text(first, call_id, cseq, extra="", body=""):
    return ("%s\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK1\r\nFrom: <sip:a@example.com>;tag=1\r\n"
            "To: <sip:b@example.com>\r\nCall-ID: %s\r\nCSeq: %s\r\n%sContent-Length: %d\r\n\r\n%s"
            % (first, call_id, cseq, extra, len(body), body))


def sll2(frame):
    """Re-wrap an Ethernet frame (no VLAN) as Linux cooked v2, as tcpdump -i any writes it."""
    return b"\x08\x00" + b"\x00" * 18 + frame[14:]


def pcapng_file(path, linktype, frames):
    """Write a minimal pcapng: one section, one interface, one enhanced packet per frame."""
    out = [struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28),
           struct.pack("<IIHHII", 1, 20, linktype, 0, 65535, 20)]
    for t, frame in frames:
        ts = int(t * 1e6)
        pad = (-len(frame)) % 4
        total = 28 + len(frame) + pad + 4
        out.append(struct.pack("<IIIIIII", 6, total, 0, ts >> 32, ts & 0xFFFFFFFF,
                               len(frame), len(frame)) + frame + b"\x00" * pad + struct.pack("<I", total))
    with open(path, "wb") as fh:
        fh.write(b"".join(out))
    return path


class ReviewPoints(Base):
    def _w(self, name, text):
        p = self.path(name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def test_point01_register_with_login_is_not_a_sip_alg_change(self):
        # Same Call-ID, two REGISTERs with different CSeq: each must be compared with its own pair.
        first = sip_text("REGISTER sip:example.com SIP/2.0", "reg-1", "1 REGISTER")
        second = sip_text("REGISTER sip:example.com SIP/2.0", "reg-1", "2 REGISTER",
                          extra="Authorization: Digest x\r\n")
        near = write_pcap(self.path("n.pcap"), [(1.0, sip_frame(first, dscp=24)),
                                                (1.2, sip_frame(second, dscp=24))])
        far = write_pcap(self.path("f.pcap"), [(1.01, sip_frame(first, dscp=24)),
                                               (1.21, sip_frame(second, dscp=24))])
        code, out = run("--near", near, "--far", far)
        self.assertNotIn("header(s) removed", out)
        self.assertIn("SIP ALG rewriting, near vs far | fine | 2 message pair(s) compared", out)

    def test_point02_dns_is_not_counted_as_audio(self):
        dns = [(1000 + i * .1, udp_frame(NEAR, FAR, 40000 + i, 53,
                                         struct.pack("!H", 0x8000 | i) + b"\x01\x00\x00\x01" + b"\x00" * 8,
                                         dscp=0)) for i in range(60)]
        p = write_pcap(self.path("dns.pcap"), rtp_run(0x1111, 100) + dns)
        s = capture.summarise(capture.read_capture(p)[0])
        self.assertEqual(s["audio"]["%s -> %s" % (NEAR, FAR)], {46: 100})
        self.assertEqual(s["rtp_count"], 100)

    def test_point03_opus_48khz_clock_is_taken_from_the_stream(self):
        pkts = [{"t": i * 0.02, "seq": i, "ts": 960 * i, "marker": 0} for i in range(200)]
        r = rtp_quality.analyse(pkts)
        self.assertEqual(r["clock"], 48000)
        self.assertEqual(r["verdict"], "fine")
        self.assertEqual(r["jitter_ms"], 0.0)

    def test_point03b_unknown_clock_is_not_checked(self):
        pkts = [{"t": i * 0.02, "seq": i, "ts": 137 * i, "marker": 0} for i in range(200)]
        r = rtp_quality.analyse(pkts)
        self.assertEqual(r["verdict"], "not checked")
        self.assertIn("clock rate unknown", r["detail"])

    def test_point04_cut_short_capture_is_not_checked(self):
        full = sip_frame(invite(), dscp=24)
        p = self.path("cut.pcap")
        with open(p, "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            fh.write(struct.pack("<IIII", 1, 0, 256, len(full)) + full[:256])
        packets, _ = capture.read_capture(p)
        self.assertTrue(packets[0]["cut"])
        good = write_pcap(self.path("ok.pcap"), [(1.0, full)])
        code, out = run("--near", good, "--far", p)
        self.assertIn("SIP messages cut short", out)
        self.assertNotIn("content-length", out)
        self.assertNotIn("needs work | SIP ALG", out)

    def test_point05_no_lines_and_comments_are_not_a_helper_on(self):
        _, st = configs.read("interface Gi0/1\nno ip inspect name FW sip\n")
        self.assertEqual(st["sip_alg"][0], "off")
        _, st = configs.read('table inet f {\n# do not use: ct helper set "sip"\n}\n')
        self.assertIsNone(st["sip_alg"][0])
        cfg = self._w("ios-off.conf", "interface Gi0/1\nno ip inspect name FW sip\n")
        _, out = run("--config", cfg)
        self.assertIn("SIP helper off", out)
        self.assertNotIn("SIP helper on", out)

    def test_point06_linux_stream_timeout_used_when_both_are_set(self):
        text = "net.netfilter.nf_conntrack_udp_timeout = 30\nnet.netfilter.nf_conntrack_udp_timeout_stream = 180\n"
        _, st = configs.read(text)
        self.assertEqual(st["udp_timeout_s"][0], 180)
        self.assertIn("one-way timeout 30", st["udp_note"])
        cfg = self._w("nf.conf", text)
        _, out = run("--config", cfg, "--keepalive", "60")
        self.assertIn("UDP timeout 180s, not shorter than the 60s keepalive interval", out)
        self.assertNotIn("needs work | UDP", out)

    def test_point07_marking_compared_by_share_per_stream(self):
        near = write_pcap(self.path("n.pcap"), rtp_run(0x77, 200, dscp=46))
        far_frames = [(t, udp_frame(NEAR, FAR, 4000, 4002, rtp(0x77, 1000 + i, 160 * i),
                                    dscp=46 if i % 10 == 0 else 0))
                      for i, (t, _) in enumerate(rtp_run(0x77, 200))]
        far = write_pcap(self.path("f.pcap"), far_frames)
        _, out = run("--near", near, "--far", far)
        self.assertIn("EF 100% at near, 10% at far", out)
        nothing = write_pcap(self.path("z.pcap"), rtp_run(0x77, 200, dscp=0))
        _, out = run("--near", nothing, "--far", nothing)
        self.assertIn("nothing to compare", out)

    def test_point08_peak_jitter_and_short_loss_burst_are_kept(self):
        r = rtp_quality.analyse(stream_pkts(600, jitter=lambda i: (9 - i % 10) * 0.02 if i < 400 else 0.0))
        self.assertEqual(r["verdict"], "needs work")
        self.assertGreater(r["jitter_ms"], 30)
        self.assertLess(r["jitter_mean_ms"], r["jitter_ms"])
        r = rtp_quality.analyse(stream_pkts(4000, skip=set(range(300, 313))))
        self.assertLess(r["loss_pct"], 1.0)
        self.assertGreaterEqual(r["worst_window_loss_pct"], 5.0)
        self.assertEqual(r["verdict"], "needs work")
        self.assertIn("one 5 s window", r["detail"])

    def test_point09_timeout_equal_to_keepalive_is_fine(self):
        cfg = self._w("eq.conf", "net.netfilter.nf_conntrack_udp_timeout = 30\n")
        code, out = run("--config", cfg, "--keepalive", "30")
        self.assertIn("UDP timeout 30s, not shorter than the 30s keepalive interval", out)
        self.assertNotIn("needs work | UDP", out)

    def test_point10_routeros_service_port_section_over_lines(self):
        export = "/ip firewall service-port\nset ftp disabled=yes\nset sip disabled=no\n/ip firewall nat\n"
        _, st = configs.read(export)
        self.assertEqual(st["sip_alg"][0], "on")
        _, st = configs.read(export.replace("set sip disabled=no", "set sip disabled=yes"))
        self.assertEqual(st["sip_alg"][0], "off")

    def test_point11_ios_nat_sip_and_udp_timeout_are_read(self):
        text = "interface Gi0/1\nno ip nat service sip udp port 5060\nip nat translation udp-timeout 60\n"
        _, st = configs.read(text)
        self.assertEqual(st["sip_alg"][0], "off")
        self.assertEqual(st["udp_timeout_s"][0], 60)
        cfg = self._w("nat.conf", text)
        _, out = run("--config", cfg, "--keepalive", "90")
        self.assertIn("UDP timeout 60s is shorter than the 90s keepalive", out)

    def test_point12_pcapng_and_linux_sll2_are_read(self):
        frames = rtp_run(0x1234, 60, dscp=46)
        classic = self.path("sll2.pcap")
        with open(classic, "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 276))
            for t, f in frames:
                f = sll2(f)
                fh.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(f), len(f)) + f)
        packets, info = capture.read_capture(classic)
        self.assertEqual(info["link"], "linux-sll2")
        self.assertEqual(len(packets), 60)
        ng = pcapng_file(self.path("n.pcapng"), 276, [(t, sll2(f)) for t, f in frames])
        packets, info = capture.read_capture(ng)
        self.assertEqual(len(packets), 60)
        self.assertEqual(capture.summarise(packets)["audio"]["%s -> %s" % (NEAR, FAR)], {46: 60})
        ng_eth = pcapng_file(self.path("e.pcapng"), 1, frames)
        code, out = run("--near", ng_eth)
        self.assertIn("(ethernet)", out)
        self.assertIn("all 60 packets marked", out)


class Layout(unittest.TestCase):
    def test_scripts_are_stdlib_only_and_small(self):
        allowed = {"os", "re", "socket", "struct", "sys", "json", "argparse", "capture", "rtp_quality",
                   "sip_alg", "configs", "audit", "contextlib", "io"}
        for name in os.listdir(SCRIPTS):
            if not name.endswith(".py"):
                continue
            path = os.path.join(SCRIPTS, name)
            self.assertLess(os.path.getsize(path), 20 * 1024, name)
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith(("import ", "from ")):
                        mod = line.split()[1].split(".")[0]
                        self.assertIn(mod, allowed, "%s imports %s" % (name, mod))

    def test_description_length(self):
        with open(os.path.join(SKILL, "SKILL.md"), encoding="utf-8") as fh:
            text = fh.read()
        desc = [l for l in text.splitlines() if l.startswith("description:")][0]
        self.assertLessEqual(len(desc[len("description:"):].strip()), 1024)


class PriorityFixDedupeTest(unittest.TestCase):
    def test_same_fix_from_both_directions_is_listed_once(self):
        rep = audit.Report()
        for direction in ("near to far", "far to near"):
            rep.add("Audio marking, %s" % direction, audit.NEEDS, "all RTP is BE",
                    "Set DSCP EF on the phone audio.")
        rep.add("Signalling marking", audit.NEEDS, "all SIP is BE", "Set CS3 on SIP.")
        text = audit.render(rep, "Test")
        fixes = text.split("## Priority fixes", 1)[1].split("## Not checked")[0]
        numbered = [line for line in fixes.splitlines() if line[:1].isdigit()]
        self.assertEqual(len(numbered), 2)
        self.assertEqual(fixes.count("Set DSCP EF on the phone audio."), 1)
        self.assertTrue(numbered[0].startswith("1. **Audio marking, near to far:**"))  # first one kept
        self.assertTrue(numbered[1].startswith("2. **Signalling marking:**"))

    def test_different_fixes_in_one_area_are_all_kept(self):
        rep = audit.Report()
        rep.add("Voice VLAN", audit.NEEDS, "a", "Fix one.")
        rep.add("Voice VLAN", audit.NEEDS, "b", "Fix two.")
        fixes = audit.render(rep, "Test").split("## Priority fixes", 1)[1]
        self.assertIn("Fix one.", fixes)
        self.assertIn("Fix two.", fixes)


if __name__ == "__main__":
    unittest.main()
