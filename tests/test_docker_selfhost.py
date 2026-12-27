"""Offline tests for docker-selfhost-problem-finder. Uses saved fixtures and a fake engine; no containers are started."""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "skills" / "docker-selfhost-problem-finder" / "scripts"
FIX = ROOT / "tests" / "fixtures" / "docker-selfhost"
sys.path.insert(0, str(SKILL))

import find_problems  # noqa: E402
import redact  # noqa: E402
import yaml_subset  # noqa: E402

SECRET = "ZZ9PLURAL-LEAK"


def cli(case, *extra, json_out=False):
    d = FIX / case
    args = [sys.executable, str(SKILL / "find_problems.py")]
    if (d / "compose.yaml").exists():
        args += ["--compose", str(d / "compose.yaml")]
    if (d / "env.txt").exists():
        args += ["--env-file", str(d / "env.txt")]
    if (d / "inspect.json").exists():
        args += ["--inspect", str(d / "inspect.json")]
    if (d / "image-inspect.json").exists():
        args += ["--image-inspect", str(d / "image-inspect.json")]
    for f in sorted(d.glob("logs-*.log")):
        args += ["--logs", "%s=%s" % (f.name[5:-4], f)]
    if (d / "df.txt").exists():
        args += ["--df", str(d / "df.txt")]
    if (d / "dfi.txt").exists():
        args += ["--df-inodes", str(d / "dfi.txt")]
    if (d / "ps.json").exists():
        args += ["--ps", str(d / "ps.json")]
    args += ["--host-arch", "x86_64", "--selinux", "Enforcing"]
    if json_out:
        args.append("--json")
    args += list(extra)
    proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
    return proc


def findings(case, *extra):
    proc = cli(case, "--json", *extra)
    return json.loads(proc.stdout)["findings"], proc.returncode


def statuses(case, check, subject=None):
    found, _ = findings(case)
    return [f["status"] for f in found if f["check"] == check and (subject is None or f["subject"] == subject)]


class Fault(unittest.TestCase):
    def test_port_clash_needs_work(self):
        self.assertIn("needs work", statuses("port_clash", "port clash"))

    def test_missing_env_names_variable_not_value(self):
        found, _ = findings("env_missing")
        hit = [f for f in found if f["check"] == "environment values" and f["status"] == "needs work"]
        self.assertTrue(any("DB_SECRET_KEY" in f["evidence"] for f in hit))
        self.assertTrue(any("DATABASE_URL" in f["evidence"] for f in hit))

    def test_permissions_mention_selinux_label(self):
        found, _ = findings("permissions")
        hit = [f for f in found if f["check"] == "volume permissions"][0]
        self.assertEqual(hit["status"], "needs work")
        self.assertIn(":Z", hit["fix"])
        self.assertIn("SELinux", hit["cause"])

    def test_unhealthy_health_check(self):
        self.assertIn("needs work", statuses("unhealthy", "health check", "api"))

    def test_dns_and_compose_network_mismatch(self):
        found, _ = findings("dns")
        dns = [f for f in found if f["check"] == "DNS and network names" and f["status"] == "needs work"]
        self.assertEqual(len(dns), 2)
        self.assertTrue(any("db" in f["evidence"] for f in dns))

    def test_loopback_listen_address(self):
        self.assertIn("needs work", statuses("loopback", "listen address", "web"))

    def test_restart_loop_with_oom_gives_cause(self):
        found, _ = findings("restart_oom")
        hit = [f for f in found if f["check"] == "restart loop"][0]
        self.assertEqual(hit["status"], "needs work")
        self.assertIn("memory", hit["cause"])

    def test_full_disk_and_inodes(self):
        self.assertEqual(statuses("disk", "disk space"), ["needs work"])
        self.assertEqual(statuses("disk", "inode count"), ["needs work"])
        self.assertIn("needs work", statuses("disk", "disk full", "web"))

    def test_image_cpu_type_mismatch(self):
        self.assertEqual(statuses("arch", "CPU type", "web"), ["needs work"])


class EmptyLogs(unittest.TestCase):
    def test_empty_logs_are_not_read_as_clean(self):
        tmp = tempfile.mkdtemp()
        try:
            inspect = os.path.join(tmp, "inspect.json")
            with open(inspect, "w") as f:
                json.dump([{"Id": "a" * 64, "Name": "/app", "RestartCount": 0,
                            "State": {"Status": "exited", "ExitCode": 3, "OOMKilled": False},
                            "Config": {"Image": "example.com/app:1", "Env": []}, "HostConfig": {}}], f)
            logs = os.path.join(tmp, "logs.txt")
            Path(logs).write_text("\n")
            proc = subprocess.run([sys.executable, str(SKILL / "find_problems.py"), "--inspect", inspect,
                                   "--logs", "app=" + logs, "--json"], capture_output=True, text=True)
            found = json.loads(proc.stdout)["findings"]
            env = [f for f in found if f["check"] == "environment values" and f["subject"] == "app"]
            self.assertEqual([f["status"] for f in env], ["could not be checked"])
            self.assertNotIn("fine", [f["status"] for f in found if f["check"] == "volume permissions"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class Healthy(unittest.TestCase):
    def test_healthy_setup_has_no_false_alarm(self):
        found, code = findings("healthy")
        self.assertEqual(code, 0)
        self.assertEqual([f for f in found if f["status"] == "needs work"], [])
        self.assertEqual([f for f in found if f["status"] == "could not be checked" and f["check"] != "health check"], [])

    def test_unseen_things_are_never_fine(self):
        found, _ = findings("secrets")
        for f in found:
            if f["status"] == "fine":
                self.assertTrue(f["evidence"], f)


class Exit(unittest.TestCase):
    def test_codes(self):
        self.assertEqual(cli("healthy").returncode, 0)
        self.assertEqual(cli("port_clash").returncode, 1)
        self.assertEqual(cli("yaml_error").returncode, 3)
        self.assertEqual(subprocess.run([sys.executable, str(SKILL / "find_problems.py")],
                                        capture_output=True).returncode, 2)

    def test_output_file_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.md")
            self.assertEqual(cli("healthy", "-o", out).returncode, 0)
            self.assertEqual(cli("healthy", "-o", out).returncode, 2)


class Secrets(unittest.TestCase):
    CASES = ["secrets", "unhealthy", "healthy", "env_missing", "yaml_error"]

    def test_no_secret_value_in_any_output(self):
        for case in self.CASES:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "r.md")
                outs = [cli(case).stdout, cli(case, json_out=True).stdout, cli(case, "-o", out).stdout]
                outs.append(Path(out).read_text() if os.path.exists(out) else "")
                for text in outs:
                    self.assertNotIn(SECRET, text)
                    self.assertNotIn("LEAK", text)  # fragments of a secret count too
                    self.assertNotIn("hunter", text)

    def test_secret_fragment_from_url_password_is_not_shown(self):
        proc = cli("secrets", "--json")
        self.assertNotIn("998877", proc.stdout)
        self.assertNotIn("554433", proc.stdout)
        self.assertNotIn("112233", proc.stdout)

    def test_error_path_never_echoes_the_bad_line(self):
        proc = cli("yaml_error")
        self.assertNotIn(SECRET, proc.stdout + proc.stderr)
        self.assertIn("could not read line 4", proc.stdout)

    def test_value_from_env_file_is_hidden_wherever_it_appears(self):
        proc = cli("secrets")
        self.assertNotIn("ZZ9PLURAL-LEAK-000011", proc.stdout)

    def test_redactor_patterns(self):
        r = redact.Redactor()
        r.learn("abcdef-1234567")
        cases = {
            "postgres://u:s3cret-pass@db.example.com/x": "postgres://[hidden]@db.example.com/x",
            "Authorization: Bearer abcdef123456789": "Authorization: [hidden] [hidden]",
            "--password=hunter22 --user x": "--password=[hidden] --user x",
            "API_KEY=zzz9999 ok": "API_KEY=[hidden] ok",
            '{"DB_PASSWORD": "hunter33"}': '{"DB_PASSWORD": "[hidden]"}',
            "value abcdef-1234567 seen": "value [hidden] seen",
        }
        for text, want in cases.items():
            with self.subTest(text=text):
                got = r(text)
                self.assertNotIn("s3cret", got)
                self.assertNotIn("abcdef123456789", got)
                self.assertEqual(got, want)


class Yaml(unittest.TestCase):
    def test_reads_common_compose_shapes(self):
        doc = yaml_subset.load("services:\n  web:\n    image: nginx:1.27  # note\n    ports:\n      - \"8080:80\"\n"
                               "    environment:\n      - TZ=UTC\n    depends_on: [db]\n  db:\n    image: 'x:1'\n")
        self.assertEqual(doc["services"]["web"]["ports"], ["8080:80"])
        self.assertEqual(doc["services"]["web"]["depends_on"], ["db"])
        self.assertEqual(doc["services"]["db"]["image"], "x:1")

    def test_refuses_unsupported_with_line_numbers(self):
        for text, line in [("a:\n  b: |\n    x\n", 2), ("a: &x 1\n", 1), ("a:\n\tb: 1\n", 2), ("a: 1\na: 2\n", 2),
                           ("a:\n    b: 1\n  c: 2\n", 3), ("a: \"open\n", 1)]:
            with self.subTest(text=text):
                with self.assertRaises(yaml_subset.YamlError) as ctx:
                    yaml_subset.load(text)
                self.assertEqual(ctx.exception.line, line)


class ReadOnly(unittest.TestCase):
    def test_guard_refuses_changes(self):
        bad = [["docker", "run", "x"], ["docker", "start", "abc"], ["docker", "rm", "-f", "abc"],
               ["docker", "exec", "abc", "sh"], ["docker", "compose", "up"], ["podman", "pull", "x"],
               ["docker", "image", "rm", "x"], ["docker", "system", "prune"], ["rm", "-rf", "/"],
               ["sh", "-c", "docker stop x"], ["docker", "volume", "ls"]]
        for argv in bad:
            with self.subTest(argv=argv[:2]):
                with self.assertRaises(ValueError):
                    find_problems.guard(argv)
        self.assertEqual(find_problems.guard(["docker", "inspect", "abc"]), ["docker", "inspect", "abc"])

    def test_live_run_issues_only_read_only_commands(self):
        tmp = tempfile.mkdtemp()
        try:
            log = os.path.join(tmp, "calls.log")
            stub = os.path.join(tmp, "docker")
            cid = "0123456789ab"
            with open(stub, "w") as f:
                f.write("#!/bin/sh\necho \"$@\" >> '%s'\n"
                        "case \"$1\" in\n"
                        "  ps) echo %s ;;\n"
                        "  inspect) cat '%s' ;;\n"
                        "  logs) echo 'Serving HTTP on 127.0.0.1 port 8000' ;;\n"
                        "  image) cat '%s' ;;\n"
                        "esac\n" % (log, cid, FIX / "loopback" / "inspect.json", FIX / "loopback" / "image-inspect.json"))
            os.chmod(stub, os.stat(stub).st_mode | stat.S_IEXEC)
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ.get("PATH", ""))
            proc = subprocess.run([sys.executable, str(SKILL / "find_problems.py"), "--live", "--engine", "docker", "--json"],
                                  capture_output=True, text=True, env=env, timeout=120)
            calls = Path(log).read_text().splitlines()
            self.assertTrue(calls, "stub was never called")
            for line in calls:
                parts = line.split()
                self.assertIn(parts[0], {"ps", "inspect", "logs", "image"}, line)
                for bad_word in ("start", "stop", "rm", "exec", "pull", "prune", "run", "kill", "restart"):
                    self.assertNotIn(bad_word, parts, line)
            self.assertIn("needs work", proc.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class PodmanMountLabels(unittest.TestCase):
    """#30: Podman inspect hides :z/:Z, so the folder's own SELinux type decides."""

    def check(self, labels):
        import mount_rules
        from unittest import mock
        containers = [{"name": "web", "runtime": "podman", "read_live": True, "mounts": [
            {"type": "bind", "source": src, "destination": "/data", "mode": ""} for src in labels]}]
        with mock.patch.object(mount_rules, "folder_label", side_effect=lambda p: labels[p]):
            return mount_rules.check(containers, {}, {"selinux": "Enforcing"}, None)

    def check_with(self, labels, **flags):
        import mount_rules
        from unittest import mock
        container = {"name": "web", "runtime": "podman", "mounts": [
            {"type": "bind", "source": src, "destination": "/data", "mode": ""} for src in labels]}
        container.update(flags)
        with mock.patch.object(mount_rules, "folder_label", side_effect=lambda p: labels[p]):
            return mount_rules.check([container], {}, {"selinux": "Enforcing"}, None)

    def test_folder_labelled_container_file_t_is_not_a_finding(self):
        out = self.check({"/srv/a": "container_file_t"})
        self.assertFalse([f for f in out if f["status"] != "fine"], out)

    def test_folder_with_another_label_names_the_gap(self):
        out = self.check({"/srv/a": "container_file_t", "/srv/b": "user_home_t"})
        work = [f for f in out if f["status"] == "needs work"]
        self.assertEqual(len(work), 1, out)
        self.assertIn("/srv/b", work[0]["evidence"])

    def test_unreadable_folder_stays_could_not_be_checked(self):
        out = self.check({"/srv/a": None})
        self.assertTrue(any(f["status"] == "could not be checked" for f in out), out)

    def test_saved_inspect_does_not_use_this_computers_labels(self):
        # #46: saved --inspect data may come from another host, so a local label must not decide.
        out = self.check_with({"/srv/a": "user_home_t"})
        self.assertFalse([f for f in out if f["status"] == "needs work"], out)
        self.assertTrue(any(f["status"] == "could not be checked" for f in out), out)

    def test_live_container_still_uses_folder_label(self):
        out = self.check_with({"/srv/b": "user_home_t"}, read_live=True)
        self.assertEqual(len([f for f in out if f["status"] == "needs work"]), 1, out)

    def test_privileged_container_is_not_flagged(self):
        out = self.check_with({"/srv/b": "user_home_t"}, read_live=True, privileged=True)
        self.assertFalse([f for f in out if f["status"] == "needs work"], out)

    def test_label_disable_container_is_not_flagged(self):
        out = self.check_with({"/srv/b": "user_home_t"}, read_live=True, security_opt=["label=disable"])
        self.assertFalse([f for f in out if f["status"] == "needs work"], out)


class InputGuards(unittest.TestCase):
    """#33: an empty or unreadable df is not reported as fine. #37: malformed input exits 2, not a traceback."""

    def run_with(self, df_text, inspect_text=None):
        tmp = tempfile.mkdtemp(prefix="dsp-guard-")
        self.addCleanup(shutil.rmtree, tmp, True)
        df = os.path.join(tmp, "df.txt")
        Path(df).write_text(df_text, encoding="utf-8")
        compose = os.path.join(tmp, "compose.yaml")
        Path(compose).write_text("services:\n  web:\n    image: nginx:1.27\n", encoding="utf-8")
        args = [sys.executable, str(SKILL / "find_problems.py"), "--compose", compose, "--df", df,
                "--host-arch", "x86_64", "--selinux", "Enforcing", "--json"]
        if inspect_text is not None:
            ins = os.path.join(tmp, "inspect.json")
            Path(ins).write_text(inspect_text, encoding="utf-8")
            args += ["--inspect", ins]
        return subprocess.run(args, capture_output=True, text=True, timeout=120)

    def test_empty_df_is_not_reported_as_fine(self):
        proc = self.run_with("df: cannot access: Permission denied\n")
        found = json.loads(proc.stdout)["findings"]
        disk = [f for f in found if f["check"] == "disk space"]
        self.assertTrue(disk, found)
        self.assertFalse(any(f["status"] == "fine" for f in disk), disk)

    def test_deeply_nested_json_exits_2_with_one_line(self):
        proc = self.run_with("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n", "[" * 100000)
        self.assertEqual(proc.returncode, 2, proc.stderr[-300:])
        self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main()
