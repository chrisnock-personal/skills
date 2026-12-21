"""Offline tests for skills/mtu-blackhole-finder/scripts/mtu_probe.py.

The ping calls are replaced by a fake path (sizes above a limit are dropped,
or answered by a local or ICMP error). Interface and route files are built
in a temporary directory. Example addresses only (198.51.100.x, 192.0.2.x).
"""
import contextlib
import importlib.util
import io
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "skills", "mtu-blackhole-finder", "scripts", "mtu_probe.py")
spec = importlib.util.spec_from_file_location("mtu_probe", SCRIPT)
mp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mp)


def path_with_limit(limit, kind="silent", mtu=None):
    """Fake probe: packets above `limit` (IP MTU) fail with `kind`, others reply."""
    def probe(size):
        if size + mp.IP_ICMP_HEADERS <= limit:
            return "ok", None
        return kind, mtu
    return probe


def make_sys(root, links, bridges=None, default_iface=None):
    """Create a fake /sys/class/net tree and /proc/net/route file under root."""
    sys_net = os.path.join(root, "sys_net")
    os.makedirs(sys_net)
    for name, mtu in links.items():
        d = os.path.join(sys_net, name)
        os.makedirs(d)
        with open(os.path.join(d, "mtu"), "w") as fh:
            fh.write("%d\n" % mtu)
    for bridge, members in (bridges or {}).items():
        os.makedirs(os.path.join(sys_net, bridge, "brif"))
        for m in members:
            os.makedirs(os.path.join(sys_net, bridge, "brif", m))
    route = os.path.join(root, "route")
    with open(route, "w") as fh:
        fh.write("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n")
        if default_iface:
            fh.write("%s\t00000000\t01000064\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" % default_iface)
        fh.write("%s\t0000A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n" % (default_iface or "eth0"))
    return sys_net, route


def args_for(sys_net, route, max_mtu=1500):
    return mp.parse_args(["198.51.100.7", "--max-mtu", str(max_mtu), "--sys-net", sys_net,
                          "--proc-route", route])


class ClassifyTests(unittest.TestCase):
    def test_reply(self):
        self.assertEqual(mp.classify(0, "1 packets transmitted, 1 received, 0% packet loss"), ("ok", None))

    def test_silent_loss(self):
        self.assertEqual(mp.classify(1, "1 packets transmitted, 0 received, 100% packet loss"),
                         ("silent", None))

    def test_local_too_big_reports_interface_mtu(self):
        text = "ping: local error: message too long, mtu=1300\n"
        self.assertEqual(mp.classify(2, text), ("local_too_big", 1300))

    def test_icmp_frag_needed_reports_mtu(self):
        text = "From 198.51.100.1 icmp_seq=1 Frag needed and DF set (mtu = 1400)\n"
        self.assertEqual(mp.classify(1, text), ("icmp_too_big", 1400))

    def test_icmp_frag_needed_without_mtu(self):
        self.assertEqual(mp.classify(1, "Frag needed and DF set"), ("icmp_too_big", None))

    def test_kernel_refusal_is_local_not_silent(self):
        text = "PING 10.250.2.10 (10.250.2.10) 1472(1500) bytes of data.\nping: sendmsg: Message too long\n"
        self.assertEqual(mp.classify(1, text), ("local_too_big", None))

    def test_unknown_host_is_an_error_not_a_loss(self):
        kind, msg = mp.classify(2, "ping: example.invalid: Name or service not known\n")
        self.assertEqual(kind, "error")
        self.assertIn("Name or service", msg)


class SearchTests(unittest.TestCase):
    def test_black_hole_at_1400(self):
        res = mp.search(path_with_limit(1400), 1472)
        self.assertEqual(res["largest_ok"], 1372)  # MTU 1400
        self.assertEqual(res["first_fail"], 1373)  # MTU 1401
        self.assertEqual(res["fail_kind"], "silent")

    def test_no_limit_up_to_max(self):
        res = mp.search(path_with_limit(1500), 1472)
        self.assertIsNone(res["first_fail"])
        self.assertEqual(res["largest_ok"], 1472)

    def test_local_limit_is_reported_as_local(self):
        res = mp.search(path_with_limit(1300, kind="local_too_big", mtu=1300), 1472)
        self.assertEqual(res["fail_kind"], "local_too_big")
        self.assertEqual(res["fail_mtu"], 1300)

    def test_icmp_limit_keeps_advertised_mtu(self):
        res = mp.search(path_with_limit(1420, kind="icmp_too_big", mtu=1420), 1472)
        self.assertEqual(res["fail_kind"], "icmp_too_big")
        self.assertEqual(res["fail_mtu"], 1420)
        self.assertEqual(mp.path_mtu(res["largest_ok"]), 1420)

    def test_icmp_then_kernel_cache_keeps_the_path_mtu(self):
        # First probe gets ICMP frag-needed (MTU 1400); afterwards the kernel refuses bigger sizes.
        def probe(size):
            if size == 1472:
                return "icmp_too_big", 1400
            if size + mp.IP_ICMP_HEADERS <= 1400:
                return "ok", None
            return "local_too_big", None
        res = mp.search(probe, 1472)
        self.assertEqual(res["fail_kind"], "icmp_too_big")
        self.assertEqual(res["fail_mtu"], 1400)
        self.assertEqual(res["icmp_mtu"], 1400)
        self.assertEqual(mp.path_mtu(res["largest_ok"]), 1400)
        findings = mp.build_findings(res, {"findings": [], "default_route": "eth0",
                                           "underlay_mtu": 65520, "interfaces": {}})
        self.assertFalse(any("BLACK HOLE" in t for _, t in findings))
        self.assertTrue(any("reported MTU 1400" in t for _, t in findings))

    def test_host_that_never_answers_is_unreachable(self):
        res = mp.search(lambda size: ("silent", None), 1472)
        self.assertFalse(res["reachable"])

    def test_mid_probe_error_aborts_and_marks_unreachable(self):
        def probe(size):
            if size == 0:
                return "ok", None
            return "error", "Network is unreachable"
        res = mp.search(probe, 1472)
        self.assertFalse(res["reachable"])
        self.assertTrue(res["error"])
        self.assertIn("Network is unreachable", res["reason"])
        findings = mp.build_findings(res, {"findings": [], "default_route": "eth0",
                                           "underlay_mtu": 1500, "interfaces": {}})
        self.assertTrue(any(lvl == mp.PROBLEM and "probe failed" in t for lvl, t in findings))

    def test_mid_binary_search_error_aborts(self):
        def probe(size):
            if size == 1472:
                return "silent", None
            if size == 0:
                return "ok", None
            return "error", "Operation not permitted"
        res = mp.search(probe, 1472)
        self.assertFalse(res["reachable"])
        self.assertTrue(res["error"])


class FindingsTests(unittest.TestCase):
    def local(self, **kw):
        base = {"findings": [], "default_route": "eth0", "underlay_mtu": 1500, "interfaces": {}}
        base.update(kw)
        return base

    def test_black_hole_is_a_problem(self):
        res = mp.search(path_with_limit(1400), 1472)
        findings = mp.build_findings(res, self.local())
        self.assertTrue(any(lvl == mp.PROBLEM and "BLACK HOLE" in t for lvl, t in findings))

    def test_no_limit_is_a_note(self):
        res = mp.search(path_with_limit(1500), 1472)
        findings = mp.build_findings(res, self.local())
        self.assertEqual([lvl for lvl, _ in findings], [mp.NOTE])

    def test_local_limit_says_it_is_local(self):
        res = mp.search(path_with_limit(1300, kind="local_too_big", mtu=1300), 1472)
        findings = mp.build_findings(res, self.local(underlay_mtu=1300, interfaces={"eth0": 1300}))
        self.assertTrue(any("own interface limits" in t for _, t in findings))

    def test_cached_path_mtu_is_not_blamed_on_the_interface(self):
        # ping says "local error: message too long, mtu=1400" for a remembered path MTU too.
        for mtu in (1400, None):
            res = mp.search(path_with_limit(1400, kind="local_too_big", mtu=mtu), 1472)
            findings = mp.build_findings(res, self.local(interfaces={"lo": 65536, "eth0": 1500}))
            text = " ".join(t for _, t in findings)
            self.assertIn("learned earlier", text)
            self.assertNotIn("own interface limits", text)
            self.assertIn(mp.PROBLEM, [lvl for lvl, _ in findings])  # still a path limit: exit 1

    def test_limit_that_matches_another_interface_stays_local(self):
        res = mp.search(path_with_limit(1420, kind="local_too_big", mtu=1420), 1472)
        findings = mp.build_findings(res, self.local(interfaces={"eth0": 1500, "wg0": 1420}))
        self.assertTrue(any("own interface limits" in t for _, t in findings))

    def test_recommendations_are_not_applied_and_use_measured_mtu(self):
        res = mp.search(path_with_limit(1400), 1472)
        recs = mp.recommendations(res, self.local())
        self.assertTrue(any("ip link set dev eth0 mtu 1400" in r for r in recs))
        self.assertTrue(any("--clamp-mss-to-pmtu" in r and "40" in r for r in recs))
        self.assertTrue(any("ICMP type 3 code 4" in r for r in recs))
        self.assertTrue(all("not applied" in r or "allow" in r or "clamp" in r for r in recs))


class LocalChecksTests(unittest.TestCase):
    def test_wireguard_above_underlay_minus_overhead_is_a_problem(self):
        with tempfile.TemporaryDirectory() as root:
            sys_net, route = make_sys(root, {"eth0": 1500, "wg0": 1500}, default_iface="eth0")
            local = mp.local_checks(sys_net, route)
            self.assertEqual(local["underlay_mtu"], 1500)
            probs = [t for lvl, t in local["findings"] if lvl == mp.PROBLEM]
            self.assertTrue(any("wg0 MTU 1500" in t and "60 bytes" in t for t in probs), probs)

    def test_wireguard_as_default_route_still_checks_against_underlay(self):
        with tempfile.TemporaryDirectory() as root:
            sys_net, route = make_sys(root, {"lo": 65536, "eth0": 1500, "wg0": 1500}, default_iface="wg0")
            local = mp.local_checks(sys_net, route)
            self.assertEqual(local["default_route"], "wg0")
            probs = [t for lvl, t in local["findings"] if lvl == mp.PROBLEM]
            self.assertTrue(any("wg0 MTU 1500" in t and "eth0 MTU 1500" in t and "60 bytes" in t for t in probs), probs)

    def test_vxlan_at_its_limit_is_fine(self):
        with tempfile.TemporaryDirectory() as root:
            sys_net, route = make_sys(root, {"eth0": 1500, "vxlan10": 1450}, default_iface="eth0")
            local = mp.local_checks(sys_net, route)
            self.assertEqual([lvl for lvl, _ in local["findings"]], [])

    def test_bridge_member_mismatch_is_a_problem(self):
        with tempfile.TemporaryDirectory() as root:
            sys_net, route = make_sys(root, {"eth0": 1500, "br0": 1500, "veth1": 1500, "veth2": 1280},
                                      bridges={"br0": ["veth1", "veth2"]}, default_iface="eth0")
            local = mp.local_checks(sys_net, route)
            probs = [t for lvl, t in local["findings"] if lvl == mp.PROBLEM]
            self.assertTrue(any("veth2 MTU 1280" in t for t in probs), probs)

    def test_unknown_overlay_is_a_note_not_a_problem(self):
        with tempfile.TemporaryDirectory() as root:
            sys_net, route = make_sys(root, {"eth0": 1500, "tun0": 1400}, default_iface="eth0")
            local = mp.local_checks(sys_net, route)
            self.assertEqual([lvl for lvl, _ in local["findings"]], [mp.NOTE])


class ArgumentTests(unittest.TestCase):
    def test_target_that_looks_like_an_option_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            mp.parse_args(["-f"])
        self.assertEqual(cm.exception.code, 2)

    def test_max_mtu_out_of_range_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            mp.parse_args(["198.51.100.7", "--max-mtu", "100"])

    def test_ipv6_literal_target_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            mp.parse_args(["2001:db8::1"])
        self.assertEqual(cm.exception.code, 2)

    def test_missing_ping_exits_3(self):
        saved = os.environ.get("PATH")
        empty = tempfile.mkdtemp()
        os.environ["PATH"] = empty
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(mp.main(["198.51.100.7"]), 3)
        finally:
            os.environ["PATH"] = saved


class RegressionTests(unittest.TestCase):
    def test_one_lost_reply_does_not_set_the_path_mtu(self):
        base = path_with_limit(1400)
        dropped = {"done": False}

        def flaky(size):
            if size == 736 and not dropped["done"]:
                dropped["done"] = True  # one lost reply on a path whose limit is 1400
                return "silent", None
            return base(size)

        res = mp.search(flaky, 1472)
        self.assertEqual(res["largest_ok"], 1372)  # MTU 1400, not 735 (MTU 763)
        self.assertEqual(res["first_fail"], 1373)

    def test_one_lost_first_reply_is_retried_not_unreachable(self):
        base = path_with_limit(1400)
        dropped = {"done": False}

        def flaky(size):
            if size == 0 and not dropped["done"]:
                dropped["done"] = True  # the first reachability echo is lost once
                return "silent", None
            return base(size)

        res = mp.search(flaky, 1472)
        self.assertTrue(res["reachable"])  # the lost first echo was retried
        self.assertEqual(res["largest_ok"], 1372)
        self.assertEqual(res["first_fail"], 1373)

    def test_unreadable_sysfs_is_a_note_not_a_crash(self):
        root = tempfile.mkdtemp()
        _, route = make_sys(root, {"eth0": 1500}, default_iface="eth0")
        args = args_for(os.path.join(root, "missing"), route)
        res = mp.run(args, probe_fn=path_with_limit(1400))
        self.assertTrue(res["path"]["reachable"])
        notes = [f["text"] for f in res["findings"] if f["level"] == mp.NOTE]
        self.assertTrue(any("could not read interface MTUs" in t for t in notes), notes)

    def test_target_with_trailing_newline_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            mp.parse_args(["example.com\n"])
        self.assertEqual(cm.exception.code, 2)


class EndToEndTests(unittest.TestCase):
    def test_full_run_text_and_json_report(self):
        with tempfile.TemporaryDirectory() as root:
            sys_net, route = make_sys(root, {"eth0": 1500, "wg0": 1500}, default_iface="eth0")
            args = args_for(sys_net, route)
            res = mp.run(args, probe_fn=path_with_limit(1400))
            self.assertEqual(res["path"]["largest_ok"], 1372)
            self.assertTrue(any(f["level"] == "PROBLEM" for f in res["findings"]))
            out = io.StringIO()
            mp.print_report(res, out)
            text = out.getvalue()
            self.assertIn("Largest working packet: MTU 1400", text)
            self.assertIn("Suggested fixes (nothing was applied)", text)
            import json
            json.loads(json.dumps(res))


if __name__ == "__main__":
    unittest.main()
