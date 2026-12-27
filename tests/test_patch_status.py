"""Offline tests for skills/safe-linux-patching/scripts/patch_status.py using captured package-manager output."""
import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "skills", "safe-linux-patching", "scripts", "patch_status.py")
FIX = os.path.join(HERE, "fixtures", "patch_status")
spec = importlib.util.spec_from_file_location("patch_status", SCRIPT)
ps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ps)


def fx(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return fh.read()


class FakeHost(ps.Host):
    """Answers commands from a table; records every command so tests can check nothing writes."""

    def __init__(self, os_release, tools, commands, files=None, boot=(), running="6.1.0-1-amd64", root=True):
        self.os_release, self.tools, self.commands = os_release, set(tools), commands
        self.files, self.boot, self.running, self.root = dict(files or {}), list(boot), running, root
        self.calls = []

    def run(self, cmd):
        self.calls.append(cmd)
        key = " ".join(cmd)
        for prefix, answer in self.commands.items():
            if key.startswith(prefix):
                return answer
        return 127, "%s: command not found" % cmd[0]

    def read(self, path):
        if path == "/etc/os-release":
            return self.os_release
        return self.files.get(path)

    def glob(self, pattern):
        if pattern == "/boot/vmlinuz-*":
            return ["/boot/vmlinuz-" + k for k in self.boot]
        return [p for p in self.files if pattern == "/etc/yum.repos.d/*.repo" and p.endswith(".repo")]

    def which(self, name):
        return name in self.tools

    def uname(self):
        return self.running

    def is_root(self):
        return self.root

    def hostname(self):
        return "web1.example.com"


DEBIAN = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\n'
UBUNTU = 'PRETTY_NAME="Ubuntu 24.04 LTS"\nID=ubuntu\nID_LIKE=debian\n'
FEDORA = 'PRETTY_NAME="Fedora Linux 43"\nID=fedora\n'
ROCKY = 'PRETTY_NAME="Rocky Linux 9"\nID="rocky"\nID_LIKE="rhel centos fedora"\n'
SUSE = 'PRETTY_NAME="openSUSE Leap 16.0"\nID="opensuse-leap"\nID_LIKE="suse opensuse"\n'

WRITE_VERBS = {"install", "upgrade", "dist-upgrade", "remove", "erase", "update", "patch", "up",
               "dup", "reboot", "makecache", "refresh", "addlock", "full-upgrade", "autoremove"}


def assert_read_only(test, host, allow=()):
    for cmd in host.calls:
        if cmd[:2] == ["apt-get", "-s"]:
            continue  # simulation only
        verbs = WRITE_VERBS - set(allow)
        test.assertFalse(verbs & set(cmd), "unexpected write command: %r" % cmd)


class AptParsing(unittest.TestCase):
    def test_debian_security_pocket(self):
        ups, kept, phased = ps.parse_apt_sim(fx("apt_debian12_upgrade.txt"))
        self.assertEqual(len(ups), 18)
        self.assertTrue(all(u["kind"] == "security" for u in ups))
        login = [u for u in ups if u["name"] == "login"][0]
        self.assertEqual(login["current"], "1:4.13+dfsg1-1+deb12u2")
        self.assertEqual(login["available"], "1:4.13.1+dfsg1-0+deb12u1")
        self.assertEqual((kept, phased), ([], []))

    def test_mixed_kernel_new_kept_back_and_multi_pocket(self):
        ups, kept, _ = ps.parse_apt_sim(fx("apt_mixed_upgrade.txt"))
        by = {u["name"]: u for u in ups}
        self.assertTrue(by["linux-image-6.8.0-45-generic"]["kernel"])
        self.assertTrue(by["linux-image-6.8.0-45-generic"]["new"])
        self.assertEqual(by["libcurl4t64"]["kind"], "security")
        self.assertEqual(by["tzdata"]["kind"], "other")
        self.assertEqual(kept, ["linux-generic", "linux-image-generic"])

    def test_held_package_shows_as_kept_back(self):
        ups, kept, _ = ps.parse_apt_sim(fx("apt_ubuntu2404_held_upgrade.txt"))
        self.assertEqual([u["name"] for u in ups], ["perl-base"])
        self.assertEqual(kept, ["dpkg"])

    def test_needrestart(self):
        reboot, svcs, kv = ps.parse_needrestart(fx("needrestart_batch_reboot.txt"))
        self.assertTrue(reboot)
        self.assertEqual(svcs, ["cron.service", "ssh.service"])
        self.assertEqual(kv["NEEDRESTART-KEXP"], "6.8.0-45-generic")
        self.assertFalse(ps.parse_needrestart(fx("needrestart_batch_ok.txt"))[0])
        self.assertFalse(ps.parse_needrestart("NEEDRESTART-KSTA: 1\n")[0])
        # needrestart's README: KSTA 0 means "unknown or failed to detect", never "no reboot".
        self.assertIsNone(ps.parse_needrestart("NEEDRESTART-KSTA: 0\n")[0])
        self.assertIsNone(ps.parse_needrestart("NEEDRESTART-VER: 3.6\n")[0])


class DnfParsing(unittest.TestCase):
    def test_dnf5_upgrades_header_keeps_first_update(self):
        ups = ps.parse_dnf_check_upgrade(fx("dnf5_check_upgrade.txt"))
        self.assertEqual(len(ups), 18)  # the captured file starts with an "Upgrades" header
        self.assertEqual((ups[0]["name"], ups[0]["arch"], ups[0]["available"]),
                         ("dnf5", "x86_64", "5.2.18.0-7.fc43"))
        text = ("Upgrades\n"
                "abrt.x86_64                        2.10.5-1.fc43     updates\n"
                "a-very-long-package-name.noarch\n"
                "                                   3.0-2.fc43        updates\n")
        rows = ps.parse_dnf_check_upgrade(text)
        self.assertEqual([(u["name"], u["available"]) for u in rows],
                         [("abrt", "2.10.5-1.fc43"),
                          ("a-very-long-package-name", "3.0-2.fc43")])

    def test_dnf5_advisories(self):
        adv = ps.parse_dnf5_advisories(fx("dnf5_advisory_updates.json"))
        self.assertEqual(adv[("dnf5", "x86_64")][:2], ("security", "Important"))
        self.assertEqual(adv[("elfutils-default-yama-scope", "noarch")][0], "enhancement")

    def test_dnf5_advisories_rejects_non_list_json(self):
        # An error object must not crash the parse: the caller falls back to updateinfo.
        with self.assertRaises(ValueError):
            ps.parse_dnf5_advisories('{"error": "No such command: advisory."}')
        with self.assertRaises(ValueError):
            ps.parse_dnf5_advisories('[{"nevra": "a.x86_64-1-1"}, "junk"]')

    def test_dnf5_advisory_object_falls_back_to_updateinfo(self):
        h = FakeHost(FEDORA, ["dnf"], {
            "dnf -q -C check-upgrade": (100, fx("dnf5_check_upgrade.txt")),
            "dnf -q -C advisory": (0, '{"error": "unexpected"}'),
            "dnf -q -C updateinfo list --updates": (0, fx("dnf4_updateinfo_updates.txt")),
            "rpm -q": (0, ""),
            "dnf -q versionlock": (0, ""),
            "dnf -q needs-restarting": (0, ""),
        })
        rep = ps.collect(h)
        self.assertEqual(rep["counts"]["updates"], 18)
        self.assertNotIn("no advisory data", " ".join(rep["warnings"]))
        assert_read_only(self, h)

    def test_unreadable_advisory_list_warns_instead_of_silently_other(self):
        five_columns = "FEDORA-2026-1234 bugfix Important abrt 2.17.0-1.fc45.x86_64\n"
        h = FakeHost(FEDORA, ["dnf"], {
            "dnf -q -C check-upgrade": (100, fx("dnf5_check_upgrade.txt")),
            "dnf -q -C advisory": (0, '{"error": "unexpected"}'),
            "dnf -q -C updateinfo list --updates": (0, five_columns),
            "rpm -q": (0, ""),
            "dnf -q versionlock": (0, ""),
            "dnf -q needs-restarting": (0, ""),
        })
        rep = ps.collect(h)
        self.assertIn("format this tool does not read", " ".join(rep["warnings"]))
        self.assertEqual(rep["counts"]["updates"], 18)

    def test_dnf4_blank_first_line_and_updateinfo(self):
        ups = ps.parse_dnf_check_upgrade(fx("dnf4_check_upgrade.txt"))
        self.assertEqual(len(ups), 23)
        self.assertEqual(ups[0]["name"], "curl-minimal")
        adv = ps.parse_dnf4_updateinfo(fx("dnf4_updateinfo_updates.txt"))
        # python3 has a Moderate and an Important advisory: keep the worse one
        self.assertEqual(adv[("python3", "x86_64")], ("security", "Important", "RLSA-2026:109345"))
        self.assertEqual(adv[("openssl", "x86_64")][1], "Important")  # epoch in NEVRA
        self.assertEqual(adv[("gnupg2", "x86_64")][1], "Low")

    def test_wrapped_line_and_obsoletes(self):
        ups = ps.parse_dnf_check_upgrade(fx("dnf4_check_upgrade_wrapped.txt"))
        self.assertEqual([u["name"] for u in ups], ["kernel", "a-very-long-package-name-for-testing-wrap"])
        self.assertTrue(ups[0]["kernel"])
        self.assertEqual(ups[1]["available"], "1.2.3-4.el9")

    def test_excludes(self):
        self.assertEqual(ps.parse_dnf_excludes(fx("dnf_conf_excludes.txt")),
                         ["kernel*", "postgresql*", "nginx", "httpd"])

    def test_split_nevra(self):
        self.assertEqual(ps.split_nevra("openssl-libs-1:3.5.10-1.el9_9.x86_64"),
                         ("openssl-libs", "x86_64", "1:3.5.10-1.el9_9"))


class ZypperParsing(unittest.TestCase):
    def test_updates_and_patches(self):
        ups = ps.parse_zypper_updates(fx("zypper_list_updates.xml"))
        self.assertEqual([u["name"] for u in ups], ["patterns-base-fips", "patterns-base-minimal_base"])
        self.assertEqual(ups[0]["current"], "20241218-lp160.5.1")
        pats = ps.parse_zypper_patches(fx("zypper_list_patches.xml"))
        self.assertEqual({p["category"] for p in pats}, {"recommended"})
        sec = ps.parse_zypper_patches(fx("zypper_list_patches_security.xml"))
        self.assertEqual([p["category"] for p in sec], ["security", "security", "recommended"])
        self.assertTrue(sec[1]["restart"])

    def test_locks(self):
        self.assertEqual(ps.parse_zypper_locks(fx("zypper_locks.txt")), ["vim"])
        self.assertEqual(ps.parse_zypper_locks(fx("zypper_locks_none.txt")), [])


class Kernel(unittest.TestCase):
    def host(self, boot, running):
        return FakeHost(DEBIAN, [], {}, boot=boot, running=running)

    def test_newer_kernel_installed(self):
        k = ps.kernel_status(self.host(["6.1.0-9-amd64", "6.1.0-10-amd64"], "6.1.0-9-amd64"))
        self.assertEqual(k["latest_installed"], "6.1.0-10-amd64")  # natural sort, not string sort
        self.assertTrue(k["newer_installed"])

    def test_running_latest_and_unknown(self):
        self.assertFalse(ps.kernel_status(self.host(["6.1.0-10-amd64"], "6.1.0-10-amd64"))["newer_installed"])
        self.assertIsNone(ps.kernel_status(self.host(["6.1.0-10-amd64"], "6.17.1-300.fc43.x86_64"))["newer_installed"])
        self.assertIsNone(ps.kernel_status(self.host([], "6.1.0-10-amd64"))["latest_installed"])


class Collect(unittest.TestCase):
    def test_ubuntu_with_reboot_flag_and_needrestart(self):
        h = FakeHost(UBUNTU, ["apt-get", "needrestart"], {
            "apt-get -s -o Debug::NoLocking=true -o APT::Get": (0, fx("apt_ubuntu2404_upgrade.txt")),
            "apt-get -s": (0, fx("apt_ubuntu2404_held_upgrade.txt")),
            "apt-mark showhold": (0, "dpkg\n"),
            "needrestart": (0, fx("needrestart_batch_reboot.txt")),
        }, files={"/var/run/reboot-required": "*** System restart required ***\n",
                  "/var/run/reboot-required.pkgs": "linux-image-6.8.0-45-generic\n"},
            boot=["6.8.0-40-generic", "6.8.0-45-generic"], running="6.8.0-40-generic")
        rep = ps.collect(h)
        self.assertEqual(rep["family"], "apt")
        self.assertEqual(rep["counts"]["security"], 1)
        self.assertEqual(rep["held"], ["dpkg"])
        self.assertEqual(rep["kept_back"], ["dpkg"])
        self.assertEqual(rep["phased"], ["dpkg"])  # only offered when phasing is ignored
        self.assertTrue(rep["reboot"]["required"])
        self.assertEqual(len(rep["reboot"]["reasons"]), 3)
        self.assertEqual(rep["services_to_restart"], ["cron.service", "ssh.service"])
        self.assertEqual(ps.exit_code(rep), 1)
        assert_read_only(self, h)

    def test_debian_clean_host_exits_zero(self):
        h = FakeHost(DEBIAN, ["apt-get", "needrestart"], {
            "apt-get -s": (0, "0 upgraded, 0 newly installed\n"),
            "apt-mark": (0, ""),
            "needrestart": (0, fx("needrestart_batch_ok.txt")),
        }, boot=["6.1.0-10-amd64"], running="6.1.0-10-amd64")
        rep = ps.collect(h)
        self.assertFalse(rep["reboot"]["required"])
        self.assertEqual(rep["warnings"], [])
        self.assertEqual(ps.exit_code(rep), 0)

    def test_apt_reboot_unknown_is_not_all_clear(self):
        h = FakeHost(DEBIAN, ["apt-get"], {
            "apt-get -s": (0, "0 upgraded, 0 newly installed\n"),
            "apt-mark": (0, ""),
        }, boot=["6.1.0-10-amd64"], running="6.17.1-300.fc43.x86_64")
        rep = ps.collect(h)
        self.assertIsNone(rep["reboot"]["required"])
        self.assertIn("reboot needed: unknown", ps.render_text(rep))
        self.assertIn("needrestart not installed", " ".join(rep["warnings"]))
        self.assertEqual(ps.exit_code(rep), 1)
        assert_read_only(self, h)

    def test_rocky_dnf4_fallbacks(self):
        h = FakeHost(ROCKY, ["dnf"], {
            "dnf -q -C check-upgrade": (100, fx("dnf4_check_upgrade.txt")),
            "dnf -q -C advisory": (2, "No such command: advisory."),
            "dnf -q -C updateinfo list --updates": (0, fx("dnf4_updateinfo_updates.txt")),
            "rpm -q": (0, "openssl.x86_64 1:3.5.1-7.el9_9\ncurl-minimal.x86_64 0:7.76.1-44.el9_9\n"),
            "dnf -q versionlock": (2, "No such command: versionlock."),
            "dnf -q needs-restarting": (1, "No such command: needs-restarting."),
        }, files={"/etc/dnf/dnf.conf": fx("dnf_conf_excludes.txt"),
                  "/etc/yum.repos.d/extra.repo": "[extra]\nexclude=java-*\n"}, root=False)
        rep = ps.collect(h)
        by = {u["name"]: u for u in rep["updates"]}
        self.assertEqual(rep["counts"]["updates"], 23)
        self.assertEqual(rep["counts"]["security"], 21)  # openssl-fips-provider, systemd-libs: no advisory
        self.assertEqual(by["openssl"]["current"], "1:3.5.1-7.el9_9")
        self.assertEqual(by["curl-minimal"]["current"], "7.76.1-44.el9_9")  # epoch 0 dropped
        self.assertIn("exclude:java-*", rep["held"])
        self.assertIsNone(rep["reboot"]["required"])
        w = " ".join(rep["warnings"])
        self.assertIn("not root", w)
        self.assertIn("needs-restarting unavailable", w)
        assert_read_only(self, h)

    def test_fedora_dnf5_and_reboot_needed(self):
        h = FakeHost(FEDORA, ["dnf"], {
            "dnf -q -C check-upgrade": (100, fx("dnf5_check_upgrade.txt")),
            "dnf -q -C advisory": (0, fx("dnf5_advisory_updates.json")),
            "rpm -q": (0, ""),
            "dnf -q versionlock": (0, ""),
            "dnf -q needs-restarting -r": (1, "Core libraries or services have been updated since boot-up:\n  * glibc\n"),
            "dnf -q needs-restarting -s": (0, "sshd.service\n"),
        })
        rep = ps.collect(h)
        self.assertGreater(rep["counts"]["security"], 0)
        self.assertTrue(rep["reboot"]["required"])
        self.assertEqual(rep["services_to_restart"], ["sshd.service"])
        assert_read_only(self, h)

    def test_dnf_no_cache_for_reboot_check_is_unknown_not_reboot(self):
        # Reviewer repro on Fedora 45, normal user with no dnf cache: needs-restarting -r exits 1
        # with the cache error, which must not be read as "reboot needed".
        cache_err = 'Cache-only enabled but no cache for repository "fedora"'
        h = FakeHost(FEDORA, ["dnf"], {
            "dnf -q -C check-upgrade": (100, fx("dnf5_check_upgrade.txt")),
            "dnf -q -C advisory": (0, fx("dnf5_advisory_updates.json")),
            "rpm -q": (0, ""),
            "dnf -q versionlock": (0, ""),
            "dnf -q needs-restarting -r": (1, cache_err + "\n"),
            "dnf -q needs-restarting -s": (1, cache_err + "\n"),
        })
        rep = ps.collect(h)
        self.assertNotEqual(rep["reboot"]["required"], True)
        self.assertEqual(rep["reboot"]["reasons"], [])
        w = " ".join(rep["warnings"])
        self.assertIn("could not check reboot status", w)
        self.assertIn("services not checked", w)
        self.assertEqual(ps.exit_code(rep), 1)  # unknown reboot state is attention, not an all clear
        assert_read_only(self, h)

    def test_dnf_versionlock_no_cache_warns_holds_not_checked(self):
        cache_err = 'Cache-only enabled but no cache for repository "fedora"'
        h = FakeHost(FEDORA, ["dnf"], {
            "dnf -q -C check-upgrade": (100, fx("dnf5_check_upgrade.txt")),
            "dnf -q -C advisory": (0, fx("dnf5_advisory_updates.json")),
            "rpm -q": (0, ""),
            "dnf -q versionlock": (1, cache_err + "\n"),
            "dnf -q needs-restarting": (0, ""),
        })
        rep = ps.collect(h)
        self.assertEqual(rep["held"], [])
        self.assertIn("held packages not checked", " ".join(rep["warnings"]))
        assert_read_only(self, h)

    def test_dnf_without_cache_cannot_check(self):
        h = FakeHost(FEDORA, ["dnf"], {"dnf -q -C check-upgrade": (1, "Cache-only enabled but no cache")})
        rep = ps.collect(h)
        self.assertEqual(ps.exit_code(rep), 3)
        self.assertIn("--refresh", " ".join(rep["warnings"]))

    def test_refresh_is_opt_in(self):
        cmds = {"dnf -q makecache": (0, ""), "dnf -q check-upgrade": (0, ""),
                "dnf -q advisory": (0, "[]"), "dnf -q versionlock": (0, ""),
                "dnf -q needs-restarting": (0, "")}
        h = FakeHost(FEDORA, ["dnf"], cmds)
        ps.collect(h, refresh=True)
        self.assertIn(["dnf", "-q", "makecache"], h.calls)
        assert_read_only(self, h, allow={"makecache"})

    def test_zypper(self):
        h = FakeHost(SUSE, ["zypper"], {
            "zypper --non-interactive --xmlout --no-refresh list-updates": (0, fx("zypper_list_updates.xml")),
            "zypper --non-interactive --xmlout --no-refresh list-patches": (0, fx("zypper_list_patches_security.xml")),
            "zypper --no-refresh locks": (0, fx("zypper_locks.txt")),
            "zypper needs-rebooting": (102, "Core libraries or services have been updated.\n"),
            "zypper ps": (4, "Please install package 'lsof' first.\n"),
        })
        rep = ps.collect(h)
        self.assertEqual(rep["counts"]["security_patches"], 2)
        self.assertEqual(rep["held"], ["vim"])
        self.assertTrue(rep["reboot"]["required"])
        self.assertIn("lsof", " ".join(rep["warnings"]))
        assert_read_only(self, h)

    def test_held_only_is_not_attention(self):
        h = FakeHost(UBUNTU, ["apt-get", "needrestart"], {
            "apt-get -s": (0, "The following packages have been kept back:\n  dpkg\n0 upgraded\n"),
            "apt-mark showhold": (0, "dpkg\n"),
            "needrestart": (0, fx("needrestart_batch_ok.txt")),
        }, files={})
        self.assertEqual(ps.exit_code(ps.collect(h)), 0)

    def test_unsupported(self):
        rep = ps.collect(FakeHost('ID=alpine\n', [], {}))
        self.assertIsNone(rep["family"])
        self.assertEqual(ps.exit_code(rep), 3)


class Output(unittest.TestCase):
    def report(self):
        h = FakeHost(DEBIAN, ["apt-get"], {"apt-get -s": (0, fx("apt_mixed_upgrade.txt")), "apt-mark": (0, "")})
        return ps.collect(h)

    def test_text_lists_security_first(self):
        text = ps.render_text(self.report())
        self.assertIn("updates: 4 (security 3, kernel 1)", text)
        self.assertLess(text.index("curl"), text.index("tzdata"))
        self.assertIn("kept back: linux-generic, linux-image-generic", text)

    def test_summarize(self):
        rep = self.report()
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "web1.json")
            with open(good, "w", encoding="utf-8") as fh:
                json.dump(rep, fh)
            bad = os.path.join(d, "db1.json")
            with open(bad, "w", encoding="utf-8") as fh:
                fh.write("ssh: connect to host db1 port 22: timed out")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = ps.main(["--summarize", good, bad])
        out = buf.getvalue()
        self.assertIn("web1.example.com", out)
        self.assertIn("ERROR", out)
        self.assertEqual(code, 3)

    def test_summarize_failed_check_shows_unknown(self):
        h = FakeHost(FEDORA, ["dnf"], {"dnf -q -C check-upgrade": (1, "no cache")})
        rep = ps.collect(h)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(rep, fh)
            table, code = ps.summarize([path])
        self.assertEqual(table.splitlines()[1].split()[2:4], ["?", "?"])
        self.assertEqual(code, 3)


    def test_zypper_list_patches_failure_is_unknown_not_zero(self):
        """#35: a failed list-patches is "unknown" and not attention-free."""
        h = FakeHost(SUSE, ["zypper"], {
            "zypper --non-interactive --xmlout --no-refresh list-updates": (0, fx("zypper_list_updates.xml")),
            "zypper --non-interactive --xmlout --no-refresh list-patches": (7, "zypper: locked\n"),
            "zypper --no-refresh locks": (0, fx("zypper_locks_none.txt")),
            "zypper needs-rebooting": (1, ""),
            "zypper ps": (4, "Please install package 'lsof' first.\n"),
        })
        rep = ps.collect(h)
        self.assertTrue(rep["patches_unknown"])
        self.assertIn("security patches could not be checked", " ".join(rep["warnings"]))
        self.assertEqual(ps.exit_code(rep), 1)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(rep, fh)
            table, code = ps.summarize([path])
        self.assertEqual(table.splitlines()[1].split()[3], "?")
        self.assertNotEqual(code, 0)

    def test_summarize_json_that_is_not_an_object_is_bad_input(self):
        """#37: a JSON list in --summarize is reported in the table, not a traceback."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "list.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump([1, 2, 3], fh)
            table, code = ps.summarize([path])
        self.assertEqual(code, 3)
        self.assertIn("TypeError", table)


if __name__ == "__main__":
    unittest.main()
