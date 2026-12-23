"""One test per review point on PR #44 (docker-selfhost-problem-finder). Offline: saved output, compose files
and a stub engine that only answers read-only commands. Nothing is started."""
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
CLI = str(SKILL / "find_problems.py")
sys.path.insert(0, str(SKILL))

import find_problems  # noqa: E402
import model  # noqa: E402
import redact  # noqa: E402

DF = "F B U A P M\n/dev/a 9 1 8 10% /\n"


def container(name="web", status="running", code=0, env=(), ports=None, err="", mode="bridge", image="example/app:1"):
    return {"Id": (name.encode().hex() + "0" * 64)[:64], "Name": "/" + name,
            "State": {"Status": status, "ExitCode": code, "Error": err, "Health": {"Status": "healthy", "Log": []}},
            "RestartCount": 0, "Config": {"Image": image, "Env": list(env), "Labels": {}},
            "HostConfig": {"NetworkMode": mode, "PortBindings": ports or {}, "RestartPolicy": {"Name": "no"}},
            "NetworkSettings": {"Ports": {}}, "Mounts": [], "Architecture": "amd64"}


def published(port):
    return {"80/tcp": [{"HostIp": "", "HostPort": port}]}


class Run:
    """Writes saved inputs into a temp folder and runs the CLI with --json."""

    def __init__(self, tmp):
        self.tmp = tmp

    def path(self, name, text):
        p = os.path.join(self.tmp, name)
        Path(p).write_text(text, encoding="utf-8")
        return p

    def saved(self, containers, logs=None, df=DF):
        args = ["--inspect", self.path("inspect.json", json.dumps(containers)),
                "--df", self.path("df.txt", df), "--df-inodes", self.path("df.txt", df), "--host-arch", "x86_64"]
        if logs is not None:
            args += ["--logs", "web=" + self.path("web.log", logs)]
        return self.cli(args)

    def compose(self, text):
        return self.cli(["--compose", self.path("compose.yaml", text), "--df", self.path("df.txt", DF),
                         "--df-inodes", self.path("df.txt", DF), "--host-arch", "x86_64"])

    def cli(self, args, env=None):
        proc = subprocess.run([sys.executable, "-B", CLI] + args + ["--json"], capture_output=True, text=True,
                              env=env, timeout=120)
        found = json.loads(proc.stdout)["findings"] if proc.stdout.startswith("{") else []
        return proc, found


def pick(found, check, status=None, subject=None):
    return [f for f in found if f["check"] == check and (status is None or f["status"] == status)
            and (subject is None or f["subject"] == subject)]


class ReviewPoints(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.r = Run(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def stub_podman(self, containers, logs):
        """A podman stand-in that answers only ps, inspect, logs and image; no other command is possible."""
        bindir = os.path.join(self.tmp, "bin")
        os.mkdir(bindir)
        live = self.r.path("live.json", json.dumps(containers))
        logs_file = self.r.path("live.log", logs)
        stub = os.path.join(bindir, "podman")
        Path(stub).write_text("#!/bin/sh\ncase \"$1\" in\n  ps) echo 0123456789ab ;;\n  inspect) cat '%s' ;;\n"
                              "  logs) cat '%s' ;;\n  image) echo '[]' ;;\nesac\n" % (live, logs_file))
        os.chmod(stub, os.stat(stub).st_mode | stat.S_IEXEC)
        env = dict(os.environ, PATH=bindir + os.pathsep + os.environ.get("PATH", ""))
        return self.r.cli(["--live", "--engine", "podman"], env=env)

    def test_point_01_live_mode_hides_env_values(self):
        # DB_LOGIN is a secret-looking name; its value appears in the live log and must not be printed.
        proc, found = self.stub_podman([container(status="exited", code=1, env=["DB_LOGIN=hunter2-plain"])],
                                       "permission denied for hunter2-plain\n")
        self.assertNotIn("hunter2", proc.stdout + proc.stderr)
        self.assertTrue(pick(found, "volume permissions", "needs work", "web"))
        self.assertIn("[hidden]", pick(found, "volume permissions", "needs work", "web")[0]["evidence"])

    def test_point_02_ordinary_values_stay_visible(self):
        proc, found = self.r.saved([container(env=["PORT=8080", "X=status"], ports=published("8080")),
                                    container("b", ports=published("8080"))])
        clash = pick(found, "port clash", "needs work")
        self.assertIn("8080", clash[0]["evidence"])
        self.assertNotIn("[hidden]", proc.stdout)
        for f in found:
            self.assertEqual(set(f), {"status", "check", "subject", "evidence", "cause", "fix"})

    def test_point_03_image_named_node_is_not_a_crash(self):
        self.assertEqual(find_problems.guard(["docker", "inspect", "node"]), ["docker", "inspect", "node"])
        proc, found = self.stub_podman([container(image="node", status="exited", code=1)], "")
        self.assertNotIn("Traceback", proc.stderr)
        self.assertIn(proc.returncode, (1, 3))
        self.assertTrue(found)

    def test_point_04_engine_start_error_is_read(self):
        msg = "driver failed programming external connectivity: Bind for 0.0.0.0:8080 failed: port is already allocated"
        _, found = self.r.saved([container(status="created", code=128, ports=published("8080"), err=msg)], logs="")
        self.assertTrue(pick(found, "port clash", "needs work", "web"))
        self.assertFalse(pick(found, "port clash", "fine"))

    def test_point_05_address_in_use_in_log_is_a_port_clash(self):
        _, found = self.r.saved([container(status="exited", code=1, ports=published("8080"))],
                                logs="Error: listen EADDRINUSE: address already in use :::8080\n")
        self.assertTrue(pick(found, "port clash", "needs work", "web"))

    def test_point_06_required_variable_is_not_a_default(self):
        _, found = self.r.compose('services:\n  web:\n    image: "a:${MUST_HAVE_IT_ZQ:?set it}"\n')
        self.assertTrue(pick(found, "environment values", "needs work", "web"))
        self.assertFalse(pick(found, "compose variables", "fine"))

    def test_point_07_default_port_is_split_correctly(self):
        _, found = self.r.compose('services:\n  a:\n    image: a\n    ports:\n      - "${A_PORT_ZQ:-8080}:80"\n'
                                  '  b:\n    image: b\n    ports:\n      - "${B_PORT_ZQ:-8080}:80"\n')
        self.assertTrue(pick(found, "port clash", "needs work", "a and b"))

    def test_point_08_host_and_shared_networks_are_not_fine(self):
        _, found = self.r.saved([container(mode="host"), container("side", mode="service:web")])
        host = pick(found, "listen address", None, "web")[0]
        self.assertNotEqual(host["status"], "fine")
        self.assertIn("host network", host["evidence"])
        shared = pick(found, "listen address", None, "side")[0]
        self.assertEqual(shared["status"], "could not be checked")
        self.assertIn("web", shared["evidence"])

    def test_point_09_read_only_snap_images_are_not_disk_faults(self):
        snap = "Filesystem Type 1024-blocks Used Available Capacity Mounted\n/dev/a ext4 9 1 8 10% /\n/dev/loop1 squashfs 9 9 0 100% /snap/core22/1\n"
        table = model.parse_df(snap)
        self.assertEqual(table, {"/": 10})
        _, found = self.r.saved([container()], logs="ok\n", df=snap)
        self.assertFalse(pick(found, "disk space", "needs work"))

    def test_point_10_all_interfaces_beat_a_localhost_banner(self):
        _, found = self.r.saved([container(ports=published("8080"))],
                                logs="Listening on 0.0.0.0:3000\nServer running at http://localhost:3000\n")
        self.assertEqual(pick(found, "listen address", None, "web")[0]["status"], "fine")
        _, alone = self.r.saved([container(ports=published("8080"))], logs="Server running at http://localhost:3000\n")
        listen = pick(alone, "listen address", None, "web")[0]
        self.assertEqual(listen["status"], "could not be checked")

    def test_point_11_client_address_is_not_a_listen_address(self):
        _, found = self.r.saved([container(ports=published("8080"), env=["DB_HOST=localhost"])], logs="ok\n")
        self.assertFalse(pick(found, "listen address", "needs work"))
        self.assertTrue(pick(found, "connection target", "needs work", "web"))

    def test_point_12_plain_sentences_are_not_missing_variables(self):
        _, found = self.r.saved([container()], logs="Read settings from environment variable APP_CONFIG\n"
                                                    "WARNING: proxy is not set\n")
        self.assertFalse(pick(found, "environment values", "needs work"))
        self.assertEqual(pick(found, "environment values", "fine", "web")[0]["status"], "fine")

    def test_point_13_escaped_dollar_is_not_a_variable(self):
        _, found = self.r.compose('services:\n  web:\n    image: a\n    command: "echo $${INSIDE_ZQ}"\n')
        self.assertFalse(any("INSIDE_ZQ" in f["evidence"] + f["subject"] for f in found))

    def test_point_14_path_is_not_a_service_name(self):
        _, found = self.r.compose('services:\n  app:\n    image: a\n    networks: [one]\n  db:\n    image: b\n'
                                  '    networks: [two]\n    environment:\n      DATA: /app/data\n')
        self.assertFalse(pick(found, "DNS and network names", "needs work"))

    def test_point_15_stopped_twin_only_matters_if_both_start(self):
        proc, found = self.r.saved([container(ports=published("8080")),
                                    container("old", status="exited", ports=published("8080"))])
        self.assertFalse(pick(found, "port clash", "needs work"))
        conditional = pick(found, "port clash", "could not be checked")
        self.assertTrue(conditional)
        self.assertIn("only matters if both are started", conditional[0]["cause"])

    def test_point_16_read_only_mount_is_not_fine(self):
        # Live finding: a write to a :ro mount logs "Read-only file system"; the report said no permission errors.
        _, found = self.r.saved([container()], logs="touch: /data/x: Read-only file system\n")
        self.assertTrue(pick(found, "volume permissions", "needs work", "web"))
        self.assertFalse(pick(found, "volume permissions", "fine", "web"))

    def test_point_17_created_twin_on_a_running_port_needs_work(self):
        # Live finding: a second container on the same host port, in state 'created' (never started), was "could not be checked".
        _, found = self.r.saved([container(ports=published("18082")),
                                 container("twin", status="created", ports=published("18082"))])
        clash = pick(found, "port clash", "needs work")
        self.assertTrue(clash)
        self.assertIn("18082", clash[0]["evidence"])

    def test_point_18_localhost_listener_gives_a_next_step(self):
        # Live finding: with no log evidence the status stays "could not be checked", and the report must say how to check it.
        _, found = self.r.saved([container(ports=published("18083"))], logs="ready\n")
        listen = pick(found, "listen address", None, "web")[0]
        self.assertEqual(listen["status"], "could not be checked")
        self.assertIn("127.0.0.1:18083", listen["fix"])

    def test_point_19_loopback_listener_without_published_port_needs_work(self):
        # Agent-trial finding: no published port, logs show 127.0.0.1 only, so other containers cannot reach it; was "fine".
        _, found = self.r.saved([container()], logs="Serving HTTP on 127.0.0.1 port 8000\n")
        listen = pick(found, "listen address", None, "web")[0]
        self.assertEqual(listen["status"], "needs work")
        self.assertFalse(pick(found, "listen address", "fine", "web"))


    def test_point_20_two_created_twins_on_one_port_need_work(self):
        # Review of 4324eb0: two containers that would both start (both 'created') graded "could not be checked".
        _, found = self.r.saved([container("a", status="created", ports=published("18084")),
                                 container("b", status="created", ports=published("18084"))])
        self.assertTrue(pick(found, "port clash", "needs work"))
        self.assertFalse(pick(found, "port clash", "could not be checked"))

    def test_point_21_skipped_selinux_check_is_named(self):
        # Review of 4324eb0: a 'fine' verdict hid that SELinux labels were never checked (no --selinux given).
        c = container(ports=published("18085"))
        c["Mounts"] = [{"Type": "bind", "Source": "/srv/data", "Destination": "/data", "Mode": ""}]
        proc, found = self.r.saved([c], logs="ready\n")
        skipped = pick(found, "SELinux labels", "could not be checked")
        self.assertTrue(skipped)
        self.assertIn("not given", skipped[0]["evidence"])
        self.assertEqual(proc.returncode, 3)


class ReviewRound2(unittest.TestCase):
    """One test per item of the second review round (items 1 to 7)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.r = Run(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_item1_full_loop_backed_data_disk_is_reported(self):
        df = "Filesystem Type 1024-blocks Used Available Capacity Mounted\n/dev/loop0 ext4 9 9 0 100% /data\n"
        _, found = self.r.saved([container()], logs="ok\n", df=df)
        self.assertEqual(pick(found, "disk space", "needs work", "/data")[0]["evidence"], "100% used")

    def test_item1_plain_df_without_type_still_skips_loop_snap_images(self):
        plain = "Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/a 9 1 8 10% /\n/dev/loop1 9 9 0 100% /snap/core22/1\n"
        self.assertEqual(model.parse_df(plain), {"/": 10})

    def test_item1_typed_df_skips_squashfs_not_loop_devices(self):
        typed = ("Filesystem Type 1024-blocks Used Available Capacity Mounted\n"
                 "/dev/loop0 squashfs 9 9 0 100% /snap/core22/1\n/dev/loop2 ext4 9 1 8 10% /data\n")
        self.assertEqual(model.parse_df(typed), {"/data": 10})

    def test_item2_loopback_publish_without_env_or_log_stays_unchecked_with_probe(self):
        _, found = self.r.saved([container(ports=published("8080"))], logs="ready\n")
        listen = pick(found, "listen address", None, "web")[0]
        self.assertEqual(listen["status"], "could not be checked")
        self.assertIn("curl", listen["fix"])

    def test_item3_unlabelled_bind_with_enforcing_selinux_needs_work_without_denial(self):
        c = container()
        c["Mounts"] = [{"Type": "bind", "Source": "/srv/app", "Destination": "/data", "Mode": "rw"}]
        args = ["--inspect", self.r.path("inspect.json", json.dumps([c])), "--df", self.r.path("df.txt", DF),
                "--df-inodes", self.r.path("df.txt", DF), "--host-arch", "x86_64", "--selinux", "Enforcing"]
        _, found = self.r.cli(args)
        self.assertEqual(pick(found, "SELinux labels", "needs work", "web")[0]["check"], "SELinux labels")

    def test_item4_unknown_logs_key_is_warned(self):
        args = ["--inspect", self.r.path("inspect.json", json.dumps([container()])), "--df", self.r.path("df.txt", DF),
                "--df-inodes", self.r.path("df.txt", DF), "--host-arch", "x86_64",
                "--logs", "nosuch=" + self.r.path("x.log", "ok\n")]
        _, found = self.r.cli(args)
        self.assertEqual(len(pick(found, "logs", "could not be checked", "nosuch")), 1)

    def test_item5_summary_says_counts_are_findings(self):
        text = find_problems.render([], {"containers": [container()]})
        self.assertIn("counts are findings, not containers", text)

    def test_item6_exec_format_error_in_logs_is_reported_without_arch(self):
        c = container()
        c["Architecture"] = ""
        _, found = self.r.saved([c], logs="exec /app: exec format error\n")
        self.assertEqual(pick(found, "CPU type", "needs work", "web")[0]["check"], "CPU type")

    def test_item7_compose_only_bind_volume_gets_a_volume_and_label_result(self):
        text = "services:\n  web:\n    image: x\n    volumes:\n      - /srv/data:/data\n"
        args = ["--compose", self.r.path("compose.yaml", text), "--df", self.r.path("df.txt", DF),
                "--df-inodes", self.r.path("df.txt", DF), "--selinux", "Enforcing"]
        _, found = self.r.cli(args)
        self.assertEqual(len(pick(found, "SELinux labels", "needs work", "web")), 1)
        self.assertEqual(len(pick(found, "volume permissions", "could not be checked", "web")), 1)


class ReviewRound3(unittest.TestCase):
    """Round three: Podman :Z false alarm (item 1), empty-log wrong key (item 2), doc note (item 3)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.r = Run(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _bind_args(self, c):
        return ["--inspect", self.r.path("inspect.json", json.dumps([c])), "--df", self.r.path("df.txt", DF),
                "--df-inodes", self.r.path("df.txt", DF), "--host-arch", "x86_64", "--selinux", "Enforcing"]

    def test_item1_podman_labelled_bind_is_could_not_be_checked_not_needs_work(self):
        c = container()
        c["OCIRuntime"] = "crun"
        c["Mounts"] = [{"Type": "bind", "Source": "/srv/app", "Destination": "/data", "Mode": ""}]
        _, found = self.r.cli(self._bind_args(c))
        self.assertEqual(pick(found, "SELinux labels", "needs work"), [])
        self.assertEqual(len(pick(found, "SELinux labels", "could not be checked", "web")), 1)

    def test_item1_docker_unlabelled_bind_on_enforcing_host_still_needs_work(self):
        c = container()
        c["Mounts"] = [{"Type": "bind", "Source": "/srv/app", "Destination": "/data", "Mode": ""}]
        _, found = self.r.cli(self._bind_args(c))
        self.assertEqual(len(pick(found, "SELinux labels", "needs work", "web")), 1)

    def test_item2_wrong_logs_key_with_empty_file_is_reported(self):
        empty = self.r.path("empty.log", "\n")
        args = ["--inspect", self.r.path("inspect.json", json.dumps([container()])), "--df", self.r.path("df.txt", DF),
                "--df-inodes", self.r.path("df.txt", DF), "--host-arch", "x86_64", "--logs", "nosuch=" + empty]
        _, found = self.r.cli(args)
        self.assertEqual(len(pick(found, "logs", "could not be checked", "nosuch")), 1)

    def test_item3_skill_says_live_mode_reads_getenforce(self):
        text = (SKILL.parent / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Live mode reads `getenforce` itself", text)


class ReviewRound4(unittest.TestCase):
    """Compose keys the reader does not read (extends, include, profiles) and YAML anchors must be named, never dropped."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.r = Run(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_extends_is_named_against_its_service(self):
        _, found = self.r.compose("services:\n  base:\n    image: x\n  web:\n    extends:\n      service: base\n")
        hits = pick(found, "compose keys", "could not be checked", "web")
        self.assertEqual(len(hits), 1)
        self.assertIn("`extends`", hits[0]["evidence"])

    def test_include_is_named_at_top_level(self):
        _, found = self.r.compose("include:\n  - path: extra.yaml\nservices:\n  web:\n    image: x\n")
        hits = pick(found, "compose keys", "could not be checked", "compose file")
        self.assertEqual(len(hits), 1)
        self.assertIn("the top level has `include`", hits[0]["evidence"])

    def test_profiles_is_named_against_its_service(self):
        _, found = self.r.compose("services:\n  db:\n    image: x\n    profiles: [\"dev\"]\n")
        hits = pick(found, "compose keys", "could not be checked", "db")
        self.assertEqual(len(hits), 1)
        self.assertIn("`profiles`", hits[0]["evidence"])

    def test_yaml_anchor_stops_the_reader_with_a_line_number(self):
        text = "x-base: &base\n  image: x\nservices:\n  web:\n    <<: *base\n"
        _, found = self.r.compose(text)
        hits = pick(found, "compose file", "could not be checked")
        self.assertEqual(len(hits), 1)
        self.assertIn("could not read line", hits[0]["evidence"])


class SecretNameParts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_short_secret_names_are_hidden_and_ordinary_names_stay(self):
        # Values echoed in a saved log line must not reach the report for DB_PW, SALT, ADMIN_PIN and similar.
        values = {"DB_PW": "dbpw-9981", "MYSQL_ROOT_PW": "rootpw-8812", "SALT": "salt-7712", "ADMIN_PIN": "pin-4471"}
        env = ["%s=%s" % kv for kv in values.items()] + ["PORT=8080", "SPINNER=spinner-live"]
        log = "permission denied for %s on port 8080, spinner-live\n" % " ".join(values.values())
        proc, found = Run(self.tmp).saved([container(env=env, ports=published("8080"))], logs=log)
        for value in values.values():
            self.assertNotIn(value, proc.stdout)
        self.assertIn("port 8080", proc.stdout)
        self.assertIn("spinner-live", proc.stdout)

    def test_name_parts_rule(self):
        for name in ("DB_PW", "SALT", "ADMIN_PIN", "MYSQL_ROOT_PW", "smtp-pass"):
            self.assertTrue(redact.name_looks_secret(name), name)
        for name in ("PORT", "SPINNER", "APP_ENV", "SHIPPING_MODE"):
            self.assertFalse(redact.name_looks_secret(name), name)


if __name__ == "__main__":
    unittest.main()
