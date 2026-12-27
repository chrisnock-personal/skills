"""Offline tests for skills/firewall-rule-review/scripts/fw_review.py."""
import hashlib
import importlib.util
import io
import json
import os
import contextlib
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "skills", "firewall-rule-review", "scripts", "fw_review.py")
spec = importlib.util.spec_from_file_location("fw_review", SCRIPT)
fw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fw)

FIX = os.path.join(HERE, "fixtures", "fw")


def fx(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return fh.read()


def run(path, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = fw.main([path] + list(args))
    return code, out.getvalue()


class Parsing(unittest.TestCase):
    def test_each_export_is_detected(self):
        for name, want in (("nftables.rules", "nftables"), ("iptables-save.txt", "iptables"),
                           ("pf.conf", "pf"), ("generic.csv", "csv")):
            self.assertEqual(fw.find_format(fx(name)), want, name)

    def test_ports(self):
        self.assertIsNone(fw.port_range("any"))
        self.assertEqual(fw.port_range("{ 80, 443 }"), [(80, 80), (443, 443)])
        self.assertEqual(fw.port_range("22-25,80"), [(22, 25), (80, 80)])
        self.assertEqual(fw.port_range("http"), [(80, 80)])
        # An unknown service name is kept as unknown, never widened to any.
        self.assertEqual(fw.port_range("not-a-service"), [(-1, -1)])

    def test_net(self):
        self.assertTrue(fw.is_any(fw.net("any")))
        self.assertTrue(fw.is_any(fw.net("")))
        self.assertEqual(fw.net("192.0.2.0/24"), __import__("ipaddress").ip_network("192.0.2.0/24"))
        self.assertIsNone(fw.net("not-an-address"))


class Review(unittest.TestCase):
    def findings(self, path):
        code, out = run(path, "--json")
        data = json.loads(out)
        return code, data["format"], [(f["severity"], f["what"]) for f in data["findings"]], data

    def test_nftables_findings(self):
        code, fmt, got, data = self.findings(os.path.join(FIX, "nftables.rules"))
        self.assertEqual((code, fmt), (1, "nftables"))
        text = " ".join(w for _, w in got)
        self.assertIn("Allow from any to any", text)
        self.assertIn("Management port exposed to any source: 22 (SSH)", text)
        self.assertIn("Telephony port exposed to any source: 5060 (SIP)", text)
        self.assertIn("Shadowed by the earlier accept rule", text)
        self.assertIn("Set bogus is never used", text)
        # The established-state rule must not shadow later new-connection rules.
        shadows = [f for f in data["findings"] if "Shadowed" in f["what"]]
        self.assertEqual(sorted(f["line"] for f in shadows), [10, 11])
        # The established-state rule must not shadow later new-connection rules.
        self.assertFalse(any("on line 8" in f["what"] for f in shadows))

    def test_iptables_findings(self):
        code, fmt, got, data = self.findings(os.path.join(FIX, "iptables-save.txt"))
        self.assertEqual((code, fmt), (1, "iptables"))
        text = " ".join(w for _, w in got)
        self.assertIn("Management port exposed to any source: 22 (SSH)", text)
        self.assertIn("Database ports exposed to any source: 3306 (MySQL), 5432 (PostgreSQL)", text)
        self.assertIn("Shadowed by the earlier accept rule", text)
        self.assertIn("Chain MYCHAIN is never referenced", text)

    def test_pf_findings(self):
        code, fmt, got, _ = self.findings(os.path.join(FIX, "pf.conf"))
        self.assertEqual((code, fmt), (1, "pf"))
        text = " ".join(w for _, w in got)
        self.assertIn("Management port exposed to any source: 22 (SSH)", text)
        self.assertIn("Telephony port exposed to any source: 5060 (SIP)", text)
        self.assertIn("Allow from any to any", text)
        self.assertIn("Set mgmt is never used", text)

    def test_csv_findings(self):
        code, fmt, got, _ = self.findings(os.path.join(FIX, "generic.csv"))
        self.assertEqual((code, fmt), (1, "csv"))
        text = " ".join(w for _, w in got)
        self.assertIn("Management port exposed to any source: 22 (SSH)", text)
        self.assertIn("Telephony port exposed to any source: 5060 (SIP)", text)

    def test_findings_are_ranked(self):
        _, _, got, _ = self.findings(os.path.join(FIX, "nftables.rules"))
        rank = {"high": 0, "medium": 1, "low": 2}
        self.assertEqual([rank[s] for s, _ in got], sorted(rank[s] for s, _ in got))

    def test_clean_ruleset_exits_zero(self):
        fd, path = tempfile.mkstemp(suffix=".rules")
        os.close(fd)
        self.addCleanup(os.remove, path)
        with open(path, "w") as fh:
            fh.write("table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n"
                     "  ct state established,related accept\n  ip saddr 192.0.2.0/24 tcp dport 22 accept\n }\n}\n")
        code, out = run(path)
        self.assertEqual(code, 0, out)
        self.assertIn("0 findings", out)

    def test_exact_rule_is_quoted(self):
        _, out = run(os.path.join(FIX, "iptables-save.txt"))
        self.assertIn("line 11: -A INPUT -p tcp -m multiport --dports 3306,5432 -j ACCEPT", out)

    def test_input_is_not_changed(self):
        path = os.path.join(FIX, "nftables.rules")
        before = hashlib.sha256(open(path, "rb").read()).hexdigest()
        run(path)
        self.assertEqual(before, hashlib.sha256(open(path, "rb").read()).hexdigest())

    def test_unreadable_file_exits_2(self):
        code, out = run("/nonexistent/rules")
        self.assertEqual((code, out), (2, ""))


class Regressions(unittest.TestCase):
    """One test for each reproduced case in the review of PR #17."""

    def review_text(self, text, *args):
        fd, path = tempfile.mkstemp(suffix=".rules")
        os.close(fd)
        self.addCleanup(os.remove, path)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        code, out = run(path, "--json", *args)
        return code, json.loads(out), out

    def whats(self, data):
        return " ".join(f["what"] for f in data["findings"])

    def test_iptables_ctstate_is_read(self):
        text = ("*filter\n:INPUT DROP [0:0]\n"
                "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
                "-A INPUT -s 192.0.2.0/24 -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        code, data, _ = self.review_text(text)
        self.assertNotIn("Allow from any to any", self.whats(data))
        self.assertNotIn("Shadowed", self.whats(data))
        self.assertEqual(code, 0)

    def test_negated_rule_never_shadows(self):
        ipt = ("*filter\n:INPUT DROP [0:0]\n-A INPUT ! -s 192.0.2.0/24 -j DROP\n"
               "-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(ipt)
        self.assertNotIn("Shadowed", self.whats(data))
        nft = ("table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n"
               "  ip saddr != 192.0.2.0/24 drop\n  ip saddr 192.0.2.0/24 tcp dport 22 accept\n }\n}\n")
        _, data, _ = self.review_text(nft)
        self.assertNotIn("Shadowed", self.whats(data))

    def test_pf_is_last_match_unless_quick(self):
        last_match = "block all\npass in proto tcp to any port 22\n"
        _, data, _ = self.review_text(last_match)
        self.assertNotIn("Shadowed", self.whats(data))
        quick = "block quick all\npass in proto tcp to any port 22\n"
        _, data, _ = self.review_text(quick)
        self.assertIn("Shadowed", self.whats(data))

    def test_nftables_set_is_unknown_not_any(self):
        text = ("table inet filter {\n set blocked { type ipv4_addr }\n chain input {\n"
                "  type filter hook input priority filter; policy drop;\n"
                "  ip saddr @blocked drop\n  ip saddr 192.0.2.0/24 tcp dport 22 accept\n }\n}\n")
        _, data, _ = self.review_text(text)
        self.assertNotIn("Shadowed", self.whats(data))
        self.assertGreaterEqual(data["partialRules"], 1)

    def test_nftables_reads_every_address_and_both_fields(self):
        rules, _, _ = fw.parse_nftables(
            "table inet filter {\n chain input {\n"
            "  ip saddr { 192.0.2.1, 0.0.0.0/0 } ip daddr 198.51.100.0/24 tcp dport 3306 accept\n }\n}\n")
        self.assertEqual(len(rules[0]["src"]), 2)
        self.assertEqual(rules[0]["dst"], [__import__("ipaddress").ip_network("198.51.100.0/24")])
        text = ("table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n"
                "  ip saddr { 192.0.2.1, 0.0.0.0/0 } tcp dport 3306 accept\n }\n}\n")
        _, data, _ = self.review_text(text)
        self.assertIn("Database port exposed to any source: 3306 (MySQL)", self.whats(data))

    def test_iptables_port_range_with_colon(self):
        text = ("*filter\n:INPUT DROP [0:0]\n"
                "-A INPUT -p tcp -m tcp --dport 3000:4000 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        self.assertIn("Database port exposed to any source: 3306 (MySQL)", self.whats(data))
        text = ("*filter\n:INPUT DROP [0:0]\n"
                "-A INPUT -p tcp -m multiport --dports 5000:6000 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        self.assertIn("5060 (SIP)", self.whats(data))

    def test_partly_read_rule_is_counted_and_never_shadows(self):
        text = ("*filter\n:INPUT DROP [0:0]\n-A INPUT -m recent --rcheck -j ACCEPT\n"
                "-A INPUT -s 192.0.2.0/24 -j DROP\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        self.assertEqual(data["partialRules"], 1)
        self.assertNotIn("Shadowed", self.whats(data))
        _, out = run(self._write(text))
        self.assertIn("only partly read", out)

    def _write(self, text):
        fd, path = tempfile.mkstemp(suffix=".rules")
        os.close(fd)
        self.addCleanup(os.remove, path)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_tables_with_the_same_chain_name_are_separate(self):
        text = ("*filter\n:CUSTOM - [0:0]\n-A CUSTOM -s 192.0.2.0/24 -j DROP\nCOMMIT\n"
                "*mangle\n:CUSTOM - [0:0]\n-A CUSTOM -s 192.0.2.0/24 -p tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        self.assertNotIn("Shadowed", self.whats(data))

    def test_accept_policy_is_reported(self):
        _, data, _ = self.review_text("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")
        self.assertIn("ACCEPT policy", self.whats(data))
        nft = ("table inet filter {\n chain input {\n  type filter hook input priority filter; policy accept;\n }\n}\n")
        _, data, _ = self.review_text(nft)
        self.assertIn("ACCEPT policy", self.whats(data))

    def test_matches_that_do_not_narrow_are_still_reported(self):
        nft = ["tcp dport 3306 counter packets 1 bytes 2 accept",
               'tcp dport 3306 accept comment "db"',
               'tcp dport 22 log prefix "ssh" accept',
               "tcp dport 22 limit rate 10/minute accept",
               'iifname { "eth0", "eth1" } tcp dport 22 accept']
        for row in nft:
            with self.subTest(row=row):
                text = ("table inet filter {\n chain input {\n"
                        "  type filter hook input priority filter; policy drop;\n  %s\n }\n}\n" % row)
                _, data, _ = self.review_text(text)
                self.assertTrue(data["findings"], row)

    def test_pf_keep_state_flags_and_label_are_fully_read(self):
        for row in ("pass in proto tcp from any to any port 22 keep state",
                    "pass in proto tcp from any to any port 22 flags S/SA keep state",
                    'pass in proto { tcp, udp } from any to any port 22 label "db"'):
            with self.subTest(row=row):
                _, data, _ = self.review_text(row + "\n")
                self.assertTrue(data["findings"], row)
                self.assertEqual(data["partialRules"], 0, row)

    def test_iptables_limit_and_counter_prefix(self):
        rows = ("-A INPUT --dport 22 -m limit --limit 5/min -j ACCEPT",
                "[12:900] -A INPUT -p tcp --dport 3306 -j ACCEPT")
        for row in rows:
            with self.subTest(row=row):
                text = "*filter\n:INPUT DROP [0:0]\n%s\nCOMMIT\n" % row
                _, data, _ = self.review_text(text)
                self.assertEqual(data["rules"], 1, row)
                self.assertTrue(data["findings"], row)
        # A rate-limited rule still lets traffic in, but never shadows a later one.
        text = ("*filter\n:INPUT DROP [0:0]\n"
                "-A INPUT -p tcp --dport 22 -m limit --limit 5/min -j ACCEPT\n"
                "-A INPUT -s 192.0.2.0/24 -p tcp --dport 3306 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        self.assertNotIn("Shadowed", self.whats(data))

    def test_comment_text_is_not_a_match(self):
        nft = ('table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n'
               '  tcp dport 22 accept comment "from ip saddr 10.0.0.1 only"\n }\n}\n')
        _, data, _ = self.review_text(nft)
        self.assertIn("Management port exposed to any source: 22 (SSH)", self.whats(data))
        ipt = ("*filter\n:INPUT DROP [0:0]\n"
               '-A INPUT -p tcp -m tcp --dport 22 -m comment --comment "ssh from -s 10.0.0.1" -j ACCEPT\nCOMMIT\n')
        _, data, _ = self.review_text(ipt)
        self.assertIn("Management port exposed to any source: 22 (SSH)", self.whats(data))

    def test_pf_short_form_keeps_the_port(self):
        _, data, _ = self.review_text("pass in on em0 proto tcp to port 3306\n")
        what = self.whats(data)
        self.assertIn("Database port exposed to any source: 3306 (MySQL)", what)
        self.assertNotIn("22 (SSH)", what)
        self.assertNotIn("5060 (SIP)", what)
        for row in ("pass in from any to port 22\n", "pass in to (em0) port 22\n"):
            with self.subTest(row=row):
                _, data, _ = self.review_text(row)
                self.assertIn("Management port exposed to any source: 22 (SSH)", self.whats(data))

    def test_normal_host_rulesets_have_no_false_alarms(self):
        for name in ("iptables-host.txt", "nftables-host.rules", "pf-host.conf", "generic-host.csv"):
            code, out = run(os.path.join(FIX, name))
            self.assertEqual(code, 0, name + "\n" + out)
            self.assertIn("0 findings", out, name)


    def test_nftables_state_set_with_spaces(self):
        rules, _, _ = fw.parse_nftables(
            "table inet filter {\n chain input {\n  ct state { established, related } accept\n }\n}\n")
        self.assertEqual(rules[0]["state"], "established,related")
        text = ("table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n"
                "  ct state { established, related } accept\n"
                "  ip saddr 192.0.2.0/24 tcp dport 22 accept\n }\n}\n")
        _, data, _ = self.review_text(text)
        self.assertNotIn("Allow from any to any", self.whats(data))
        self.assertNotIn("Management port", self.whats(data))

    def test_interface_set_is_partial_not_any(self):
        text = ("table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n"
                "  iifname { \"lo\", \"wg0\" } accept\n"
                "  ip saddr 192.0.2.0/24 tcp dport 22 accept\n }\n}\n")
        _, data, _ = self.review_text(text)
        self.assertEqual([f["severity"] for f in data["findings"] if f["severity"] == "high"], [])
        self.assertNotIn("Shadowed", self.whats(data))

    def test_icmp_rules_get_no_port_findings(self):
        for text in ("table inet filter {\n chain input {\n  icmp type echo-request accept\n }\n}\n",
                     "*filter\n:INPUT DROP [0:0]\n-A INPUT -p icmp -j ACCEPT\nCOMMIT\n"):
            _, data, _ = self.review_text(text)
            what = self.whats(data)
            for word in ("SSH", "MySQL", "SIP", "Allow from any to any"):
                self.assertNotIn(word, what, text)

    def test_unmodelled_nftables_matches_are_partial(self):
        lines = ["ether saddr 00:11:22:33:44:55 drop", "meta skuid 1000 drop", "pkttype host drop",
                 "ct status dnat accept", "tcp flags syn accept"]
        rules, _, _ = fw.parse_nftables(
            "table inet filter {\n chain input {\n" + "".join("  %s\n" % x for x in lines) + " }\n}\n")
        self.assertEqual([r["partial"] for r in rules], [True] * len(lines))
        text = ("table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n"
                "  ether saddr 00:11:22:33:44:55 drop\n"
                "  ip saddr 192.0.2.0/24 tcp dport 22 accept\n }\n}\n")
        _, data, _ = self.review_text(text)
        self.assertNotIn("Shadowed", self.whats(data))

    def test_nft_reject_with_variants_are_reject_and_fully_read(self):
        # Lab export t8.nft: "reject with icmp port-unreachable" used to leave the words unmodelled.
        lines = ["ip saddr 10.1.3.0/24 udp dport 5061 reject with icmp port-unreachable",
                 "tcp dport 22 reject with tcp reset",
                 "ip6 daddr ::1 reject with icmpv6 type addr-unreachable",
                 "ip saddr 10.1.2.0/24 udp dport 5060 reject"]
        rules, _, _ = fw.parse_nftables(
            "table inet filter {\n chain input {\n" + "".join("  %s\n" % x for x in lines) + " }\n}\n")
        self.assertEqual([r["action"] for r in rules], ["reject"] * 4)
        self.assertEqual([r["partial"] for r in rules], [False] * 4, [r["raw"] for r in rules])
        self.assertEqual([r.get("reject_with") for r in rules],
                         ["icmp port-unreachable", "tcp reset", "icmpv6 type addr-unreachable", None])

    def test_iptables_reject_with_variants_are_reject_and_fully_read(self):
        # Lab export t9.v4: "--reject-with icmp-port-unreachable" used to be an unmodelled option.
        text = ("*filter\n:INPUT ACCEPT [0:0]\n"
                "-A INPUT -s 10.1.3.0/24 -p udp --dport 5061 -j REJECT --reject-with icmp-port-unreachable\n"
                "-A INPUT -p tcp --dport 22 -j REJECT --reject-with tcp-reset\n"
                "-A INPUT -s 10.1.2.0/24 -p udp --dport 5060 -j REJECT\nCOMMIT\n")
        rules, _ = fw.parse_iptables(text)
        self.assertEqual([r["action"] for r in rules], ["reject"] * 3)
        self.assertEqual([r["partial"] for r in rules], [False] * 3)
        self.assertEqual([r.get("reject_with") for r in rules], ["icmp-port-unreachable", "tcp-reset", None])

    def test_reject_with_variant_still_shadows_later_rules(self):
        text = ("*filter\n:INPUT ACCEPT [0:0]\n"
                "-A INPUT -s 10.1.3.0/24 -p udp --dport 5061 -j REJECT --reject-with icmp-port-unreachable\n"
                "-A INPUT -s 10.1.3.0/24 -p udp --dport 5061 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        self.assertEqual(data["partialRules"], 0)
        self.assertIn("Shadowed", self.whats(data))

    def test_pf_address_and_protocol_lists(self):
        text = ("block in quick from { 192.0.2.1, 192.0.2.2 } to any\n"
                "pass in proto { tcp, udp } from 192.0.2.3 to any port 22\n")
        rules, _ = fw.parse_pf(text)
        self.assertEqual([str(n) for n in rules[0]["src"]], ["192.0.2.1/32", "192.0.2.2/32"])
        _, data, _ = self.review_text(text)
        self.assertNotIn("Shadowed", self.whats(data))


def whats_of(findings):
    return [w for _, w, _ in findings]


class HuntRegressions(unittest.TestCase):
    """Bugs found in the bug hunt. Each test failed before its fix."""

    def review_text(self, text, fmt):
        if fmt == "nftables":
            if "chain" not in text:
                text = "table inet filter {\n chain input {\n  %s\n }\n}\n" % text.strip()
            rules, sets, policies = fw.parse_nftables(text)
            return fw.review(rules, {"sets": sets, "policies": policies})
        if fmt == "iptables":
            rules, parsed = fw.parse_iptables(text)
            return fw.review(rules, parsed)
        if fmt == "pf":
            rules, structures = fw.parse_pf(text)
            structures["chains"] = []
            structures["sets"] = structures.pop("tables", {})
            return fw.review(rules, structures)
        return fw.review(fw.parse_csv(text))

    def test_nft_comment_word_drop_does_not_change_action(self):
        f = self.review_text('tcp dport 22 accept comment "rule to drop old ssh"\n', "nftables")
        self.assertIn("Management port exposed to any source: 22 (SSH)", " ".join(whats_of(f)))

    def test_nft_comment_word_jump_does_not_change_action(self):
        f = self.review_text('tcp dport 23 accept comment "jump box access"\n', "nftables")
        self.assertIn("Management port exposed to any source: 23 (Telnet)", " ".join(whats_of(f)))

    def test_nft_new_state_is_not_established(self):
        f = self.review_text("ct state { established, related, new } tcp dport 22 accept\n", "nftables")
        self.assertTrue(any("22 (SSH)" in w for w in whats_of(f)), whats_of(f))

    def test_nft_established_related_is_still_not_an_exposure(self):
        f = self.review_text("ct state { established, related } tcp dport 22 accept\n", "nftables")
        self.assertEqual(f, [])

    def test_iptables_proto_all_is_any(self):
        f = self.review_text("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p all -j ACCEPT\nCOMMIT\n", "iptables")
        self.assertIn("Allow from any to any, with no port limit", whats_of(f))

    def test_iptables_new_with_established_is_not_established(self):
        f = self.review_text("*filter\n-A INPUT -p tcp -m conntrack --ctstate NEW,ESTABLISHED --dport 22 -j ACCEPT\n"
                             "COMMIT\n", "iptables")
        self.assertTrue(any("22 (SSH)" in w for w in whats_of(f)), whats_of(f))

    def test_pf_anchor_with_pass_rule_does_not_crash(self):
        text = 'anchor "ops/ext"\npass in quick proto tcp from any to any port 22\n'
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "pf.conf")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            code, out = run(path)  # must not raise
        self.assertEqual(code, 1, out)
        self.assertNotIn("never referenced", out)

    def test_pf_glued_negation_is_still_read(self):
        f = self.review_text("pass in quick proto tcp from !192.0.2.0/24 to any port 22\n", "pf")
        self.assertTrue(any("22 (SSH)" in w for w in whats_of(f)), whats_of(f))

    def test_csv_zero_address_is_any(self):
        f = self.review_text("action,proto,src,dst,dport\nallow,tcp,0.0.0.0,any,22\n", "csv")
        self.assertTrue(any("22 (SSH)" in w for w in whats_of(f)), whats_of(f))

    def test_csv_star_is_any(self):
        f = self.review_text("action,proto,src,dst,dport\nallow,tcp,*,any,22\n", "csv")
        self.assertTrue(any("22 (SSH)" in w for w in whats_of(f)), whats_of(f))

    def test_csv_unparsed_source_is_never_a_silent_pass(self):
        f = self.review_text("action,proto,src,dst,dport\nallow,tcp,192.0.2.0/33,any,22\n", "csv")
        self.assertTrue(f, "an unreadable source must give a finding, not a clean pass")

    def test_csv_bom_is_handled(self):
        text = "\ufeffaction,proto,src,dst,dport\nallow,tcp,any,any,22\n"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "rules.csv")
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)
            code, out = run(path)
        self.assertEqual(code, 1, out)
        self.assertIn("SSH", out)

    def test_empty_input_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "empty.txt")
            open(path, "w").close()
            code, out = run(path)
        self.assertEqual(code, 2, out)

    def test_csv_row_starting_with_block_is_not_pf(self):
        self.assertEqual(fw.find_format("block,any,any,any,\n"), "csv")

    def test_telnet_name_is_known(self):
        f = self.review_text("tcp dport telnet accept\n", "nftables")
        self.assertTrue(any("23 (Telnet)" in w for w in whats_of(f)), whats_of(f))

    def test_unknown_service_name_is_flagged(self):
        f = self.review_text("action,proto,src,dst,dport\nallow,tcp,any,any,frobnicate\n", "csv")
        self.assertTrue(f, "an unknown service name must not pass silently")


class LiveTrialFalsePositives(Regressions):
    """One test for each false positive found when the skill was tried on a real
    phone-system ruleset (282 rules). The rulesets here are invented, in the same shape."""

    def by_line(self, data, line):
        return [f for f in data["findings"] if f["line"] == line]

    def test_broadcast_only_rule_is_not_an_exposure(self):
        text = ("*filter\n:INPUT DROP [0:0]\n"
                "-A INPUT -d 255.255.255.255/32 -j ACCEPT\n"
                "-A INPUT -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT\n"
                "-A INPUT -m pkttype --pkt-type multicast -j ACCEPT\n"
                "-A INPUT -m addrtype --dst-type BROADCAST -j ACCEPT\nCOMMIT\n")
        code, data, out = self.review_text(text)
        self.assertEqual(code, 0, out)
        self.assertEqual(data["partialRules"], 0)

    def test_multicast_only_rule_never_shadows_unicast_rules(self):
        text = ("*filter\n:INPUT DROP [0:0]\n"
                "-A INPUT -m pkttype --pkt-type multicast -j ACCEPT\n"
                "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        self.assertNotIn("Shadowed", self.whats(data))
        self.assertIn("Management port exposed to any source: 22 (SSH)", self.whats(data))
        nft = ("table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n"
               "  meta pkttype multicast accept\n  fib daddr type broadcast accept\n"
               "  tcp dport 22 accept\n }\n}\n")
        _, data, _ = self.review_text(nft)
        self.assertNotIn("Shadowed", self.whats(data))
        self.assertEqual(data["partialRules"], 0)
        self.assertEqual([f["line"] for f in data["findings"]], [6])

    def test_chain_reached_through_a_port_jump_keeps_that_port(self):
        text = ("*filter\n:INPUT DROP [0:0]\n:ratelimit - [0:0]\n"
                "-A INPUT -p tcp -m tcp --dport 84 -j ratelimit\n"
                "-A ratelimit -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        what = self.whats(data)
        self.assertNotIn("Allow from any to any", what)
        self.assertNotIn("no port limit", what)
        self.assertIn("on a port set", " ".join(f["what"] for f in self.by_line(data, 5)))
        nft = ("table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n"
               "  tcp dport 84 jump ratelimit\n }\n chain ratelimit {\n  accept\n }\n}\n")
        _, data, _ = self.review_text(nft)
        self.assertNotIn("Allow from any to any", self.whats(data))

    def test_chain_reached_from_a_source_limit_is_not_exposed(self):
        text = ("*filter\n:INPUT DROP [0:0]\n:zone-trusted - [0:0]\n:svc-ssh - [0:0]\n"
                "-A INPUT -s 192.0.2.0/24 -j zone-trusted\n"
                "-A zone-trusted -j svc-ssh\n"
                "-A svc-ssh -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        self.assertNotIn("22 (SSH)", self.whats(data))

    def test_a_chain_reached_two_ways_is_judged_on_the_open_one(self):
        text = ("*filter\n:INPUT DROP [0:0]\n:svc-ssh - [0:0]\n"
                "-A INPUT -s 192.0.2.0/24 -j svc-ssh\n"
                "-A INPUT -i eth0 -j svc-ssh\n"
                "-A svc-ssh -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        self.assertIn("Management port exposed to any source: 22 (SSH)", self.whats(data))

    def test_ssh_in_a_chain_nothing_reaches_is_not_an_exposure(self):
        text = ("*filter\n:INPUT DROP [0:0]\n:zone-internal - [0:0]\n:svc-ssh - [0:0]\n"
                "-A zone-internal -j svc-ssh\n"
                "-A svc-ssh -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        what = self.whats(data)
        self.assertNotIn("22 (SSH)", what)
        self.assertIn("Chain zone-internal is never referenced", what)
        self.assertIn("Chain svc-ssh is only reached from chains that are never used", what)

    def test_a_pasted_fragment_without_built_in_chains_is_still_judged(self):
        _, data, _ = self.review_text("*filter\n:svc - [0:0]\n-A svc -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        self.assertIn("22 (SSH)", self.whats(data))
        nft = "table inet filter {\n chain svc {\n  tcp dport 22 accept\n }\n}\n"
        _, data, _ = self.review_text(nft)
        self.assertIn("22 (SSH)", self.whats(data))

    def test_rtp_range_is_a_wide_range_not_memcached(self):
        text = ("*filter\n:INPUT DROP [0:0]\n"
                "-A INPUT -p udp -m udp --dport 10000:20000 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        self.assertEqual(len(data["findings"]), 1)
        f = data["findings"][0]
        self.assertEqual(f["severity"], "medium")
        self.assertIn("Wide port range 10000-20000", f["what"])
        self.assertNotIn("Database port", f["what"])
        # A whole-range allow still names what it opens, and is never silent.
        _, data, _ = self.review_text("*filter\n:INPUT DROP [0:0]\n"
                                      "-A INPUT -p tcp -m tcp --dport 1:65535 -j ACCEPT\nCOMMIT\n")
        self.assertIn("22 (SSH)", self.whats(data))

    def test_one_finding_per_rule(self):
        text = ("*filter\n:INPUT DROP [0:0]\n"
                "-A INPUT -p tcp -m multiport --dports 22,3306,5060 -j ACCEPT\nCOMMIT\n")
        _, out_data, out = self.review_text(text)
        self.assertEqual(len(out_data["findings"]), 1, out)
        f = out_data["findings"][0]
        self.assertEqual(f["severity"], "high")
        for word in ("22 (SSH)", "3306 (MySQL)", "5060 (SIP)"):
            self.assertIn(word, f["what"])

    def test_ipv4_and_ipv6_exports_in_one_file_stay_apart(self):
        block = ("*filter\n:INPUT DROP [0:0]\n"
                 "-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(block + block)
        self.assertNotIn("Shadowed", self.whats(data))
        self.assertEqual(sorted(f["line"] for f in data["findings"]), [3, 7])

    def test_only_input_and_forward_accept_policies_are_reported(self):
        text = ("*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n"
                "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")
        code, data, out = self.review_text(text)
        self.assertEqual(code, 0, out)
        _, data, _ = self.review_text("*filter\n:FORWARD ACCEPT [0:0]\nCOMMIT\n")
        self.assertIn("FORWARD has an ACCEPT policy", self.whats(data))
        nft = ("table inet filter {\n chain output {\n  type filter hook output priority filter; policy accept;\n"
               " }\n}\ntable ip nat {\n chain pre {\n  type nat hook prerouting priority dstnat; policy accept;\n"
               " }\n}\n")
        code, data, out = self.review_text(nft)
        self.assertEqual(code, 0, out)

    def test_trusted_source_with_no_port_limit_is_not_called_egress(self):
        text = ("*filter\n:INPUT DROP [0:0]\n:zone-trusted - [0:0]\n"
                "-A INPUT -s 192.0.2.0/24 -j zone-trusted\n"
                "-A zone-trusted -j ACCEPT\nCOMMIT\n")
        _, data, _ = self.review_text(text)
        what = self.whats(data)
        self.assertIn("from a limited source", what)
        self.assertNotIn("any destination", what)


class ReTrialFalseNegatives(Regressions):
    """Cases from the live re-trial: a real exposure must be reported, and a rule
    that can never match reports only that it is shadowed."""

    RULES = ("*filter\n:INPUT DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:svc-a - [0:0]\n"
             "-A INPUT -p tcp -m tcp --dport 2201 -j svc-a\n"                       # line 5
             "-A INPUT ! -s 192.0.2.0/24 -p tcp -m tcp --dport 2203 -j ACCEPT\n"    # line 6
             "-A INPUT -d 192.0.2.10/32 -p tcp -m tcp --dport 2205 -j ACCEPT\n"     # line 7
             "-A INPUT -p tcp -m multiport --dports 2204,3306 -j ACCEPT\n"          # line 8
             "-A INPUT -p tcp -j DROP\n"                                            # line 9
             "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"                        # line 10
             "-A OUTPUT -d 192.0.2.20/32 -p tcp -m tcp --dport 443 -j ACCEPT\n"     # line 11
             "-A svc-a -j ACCEPT\n"                                                 # line 12
             "COMMIT\n")

    def by_line(self):
        _, data, _ = self.review_text(self.RULES)
        out = {}
        for f in data["findings"]:
            if f.get("line"):
                out[f["line"]] = (f["severity"], f["what"])
        return out

    def test_negated_source_is_an_exposure(self):
        sev, what = self.by_line()[6]
        self.assertEqual(sev, "medium")
        self.assertIn("2203", what)
        self.assertIn("all except source 192.0.2.0/24", what)

    def test_destination_only_rule_is_open_to_any_source(self):
        sev, what = self.by_line()[7]
        self.assertIn("any source", what)
        self.assertIn("2205", what)

    def test_unnamed_port_in_a_multiport_list_is_not_hidden(self):
        sev, what = self.by_line()[8]
        self.assertEqual(sev, "high")
        self.assertIn("3306 (MySQL)", what)
        self.assertIn("2204", what)

    def test_shadowed_rule_is_only_reported_as_shadowed(self):
        sev, what = self.by_line()[10]
        self.assertEqual(sev, "low")
        self.assertIn("Shadowed", what)
        self.assertNotIn("exposed", what)

    def test_jump_names_the_parent_port(self):
        self.assertIn("2201", self.by_line()[12][1])

    def test_outbound_port_is_not_reported_as_open(self):
        self.assertNotIn(11, self.by_line())


class InputGuards(unittest.TestCase):
    """#31: text that is not a rule list is refused, never reported as clean. #36: -g is a jump. #37: bad input exits 2."""

    def write(self, text):
        fh = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
        fh.write(text)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def test_iptables_s_output_is_refused_not_read_as_clean_csv(self):
        path = self.write("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 3306 -j ACCEPT\n")
        code, out = run(path)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

    def test_csv_without_an_action_column_is_refused(self):
        path = self.write("Rule,Policy,Source Address,Service\n1,Allow,any,3306\n")
        self.assertEqual(run(path)[0], 2)

    def test_goto_is_followed_to_the_database_port(self):
        path = self.write("*filter\n:INPUT DROP [0:0]\n:X - [0:0]\n-A INPUT -g X\n"
                          "-A X -p tcp --dport 3306 -j ACCEPT\nCOMMIT\n")
        code, out = run(path)
        self.assertEqual(code, 1)
        self.assertIn("3306", out)
        self.assertNotIn("never referenced", out)

    def test_a_very_long_csv_field_exits_2_without_a_traceback(self):
        path = self.write("action,dst\nallow," + "x" * 200000 + "\n")
        self.assertEqual(run(path)[0], 2)


if __name__ == "__main__":
    unittest.main()
