"""Offline tests for skills/local-ci-run/scripts/local_ci.py.

Container runs use a fake engine on disk that logs every call, so no podman or docker is needed.
"""
import contextlib
import io
import os
import stat
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "skills", "local-ci-run", "scripts"))
import local_ci  # noqa: E402

FAKE_ENGINE = r'''#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
log = open(os.environ["FAKE_LOG"], "a")
if a[0] == "--version":
    print("fake-engine 1.0"); sys.exit(0)
if a[0] == "run":
    log.write("run " + " ".join(a) + "\n")
    if os.environ.get("FAKE_RUN_FAIL"):
        sys.stderr.write("Error: image not known\n"); sys.exit(125)
    print("abc123"); sys.exit(0)
if a[0] == "exec":
    env = dict(a[i + 1].split("=", 1) for i, x in enumerate(a) if x == "-e")
    if "chmod" in a:
        log.write("cleanup as " + a[a.index("--user") + 1] + "\n"); sys.exit(0)
    if "-w" not in a:  # setup command run as root before the steps
        log.write("setup " + ("sudo-shim" if "/usr/local/bin/sudo" in a[-1] else "runner-user") + "\n")
        sys.exit(1 if os.environ.get("FAKE_NO_SUDO") and "sudoers" in a[-1] else 0)
    wd = a[a.index("-w") + 1]
    script = env["LOCAL_CI_SCRIPT"]
    user = a[a.index("--user") + 1] if "--user" in a else "root"
    log.write("exec wd=%s user=%s home=%s greeting=%s wrap=%s script=%s\n" % (
        wd, user, env.get("HOME"), env.get("GREETING"), a[-1].split()[1], script.strip()))
    print("output of: " + script.strip())
    sys.exit(7 if "exit 7" in script else 0)
if a[0] == "rm":
    log.write("rm " + a[-1] + "\n"); sys.exit(0)
sys.exit(99)
'''

WORKFLOW = """\
name: demo   # trailing comment
on:
  push:
    branches: [main]
env:
  GREETING: hello ${{ matrix.py }}
jobs:
  test:
    runs-on: ubuntu-latest
    container: python:${{ matrix.py }}-slim
    strategy:
      matrix:
        py: ["3.9", '3.13']
    steps:
    - uses: actions/checkout@v4
    - name: Unit tests
      run: |
        echo "a # not a comment"
        python -m unittest
    - name: In a subfolder
      working-directory: sub
      shell: bash
      run: ls
"""


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


class YamlTests(unittest.TestCase):
    def test_workflow_shape(self):
        wf = local_ci.load_yaml(WORKFLOW)
        self.assertEqual(wf["name"], "demo")
        self.assertEqual(wf["on"], {"push": {"branches": ["main"]}})
        steps = wf["jobs"]["test"]["steps"]
        self.assertEqual(steps[0], {"uses": "actions/checkout@v4"})
        self.assertEqual(steps[1]["run"], 'echo "a # not a comment"\npython -m unittest\n')
        self.assertEqual(wf["jobs"]["test"]["strategy"]["matrix"]["py"], ["3.9", "3.13"])

    def test_scalars_and_flow(self):
        doc = local_ci.load_yaml("a: 'it''s'\nb: \"x: y\"\nc: [1, {k: v}, 'z']\nd:\ne: False\n"
                                 "f: >-\n  one\n  two\n\n  three\ng: |-\n  l1\n    l2\n")
        self.assertEqual(doc, {"a": "it's", "b": "x: y", "c": ["1", {"k": "v"}, "z"], "d": None,
                               "e": "false", "f": "one two\nthree", "g": "l1\n  l2"})

    def test_nested_sequences(self):
        self.assertEqual(local_ci.load_yaml("- - a\n  - b\n- c: d\n  e: f\n"), [["a", "b"], {"c": "d", "e": "f"}])

    def test_rejects_anchors_and_bad_indent(self):
        with self.assertRaises(local_ci.YamlError):
            local_ci.load_yaml("a: &x 1\nb: *x\n")
        with self.assertRaises(local_ci.YamlError):
            local_ci.load_yaml("a: 1\n    b: 2\n")


class MatrixTests(unittest.TestCase):
    def test_product_exclude_include(self):
        missing = []
        combos = local_ci.expand_matrix({
            "os": ["a", "b"], "py": ["1", "2"],
            "exclude": [{"os": "b", "py": "2"}],
            "include": [{"py": "1", "extra": "x"}, {"os": "c", "py": "9"}]}, missing)
        self.assertEqual(combos, [{"os": "a", "py": "1", "extra": "x"}, {"os": "a", "py": "2"},
                                  {"os": "b", "py": "1", "extra": "x"}, {"os": "c", "py": "9"}])
        self.assertEqual(missing, [])

    def test_include_only_extends_original_combinations(self):
        m = {"os": ["a"], "include": [{"extra": 1}, {"os": "b", "x": 2}, {"os": "b", "y": 3}]}
        got = local_ci.expand_matrix(m, [])
        self.assertEqual(got, [{"os": "a", "extra": 1}, {"os": "b", "x": 2}, {"os": "b", "y": 3}])
        got = local_ci.expand_matrix({"include": [{"x": 1}, {"y": 2}]}, [])
        self.assertEqual(got, [{"x": 1}, {"y": 2}])

    def test_expression_matrix_is_reported(self):
        missing = []
        self.assertEqual(local_ci.expand_matrix("${{ fromJSON(needs.a.outputs.m) }}", missing), [{}])
        self.assertTrue(missing)


class PlanTests(unittest.TestCase):
    def plan(self, text, images=None, only=None):
        return local_ci.plan_workflow(local_ci.load_yaml(text), only, images or {})

    def test_container_matrix_and_env(self):
        plans = self.plan(WORKFLOW)
        self.assertEqual([p["image"] for p in plans], ["docker.io/library/python:3.9-slim",
                                                        "docker.io/library/python:3.13-slim"])
        run = [s for s in plans[0]["steps"] if s["kind"] == "run"]
        self.assertEqual(run[0]["env"]["GREETING"], "hello 3.9")
        self.assertEqual(plans[0]["steps"][0]["kind"], "ok")
        self.assertIsNone(plans[0]["blocked"])

    def test_image_choice_for_host_jobs(self):
        wf = ("jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/setup-python@v5\n"
              "        with:\n          python-version: '3.12'\n      - run: pytest\n"
              "  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n")
        a, b = self.plan(wf)
        self.assertEqual(a["image"], "docker.io/library/python:3.12-slim")
        self.assertIn("--image b=IMAGE", b["blocked"])
        b2 = self.plan(wf, {"b": "ghcr.io/example/builder:1"})[1]
        self.assertEqual((b2["image"], b2["blocked"]), ("ghcr.io/example/builder:1", None))

    def test_things_that_cannot_run_locally(self):
        wf = ("jobs:\n  w:\n    runs-on: windows-latest\n    steps:\n      - run: dir\n"
              "  r:\n    uses: example/repo/.github/workflows/x.yml@main\n"
              "  c:\n    if: contains(github.event.head_commit.message, 'x')\n    runs-on: ubuntu-latest\n    container: alpine\n"
              "    steps:\n      - run: true\n"
              "  s:\n    runs-on: ubuntu-latest\n    container: alpine\n    services:\n      db:\n        image: postgres\n"
              "    steps:\n      - run: echo ${{ secrets.TOKEN }}\n      - uses: example/deploy@v1\n"
              "      - run: true\n        shell: pwsh\n      - run: true\n        if: github.ref == 'main'\n")
        w, r, c, s = self.plan(wf)
        self.assertIn("Windows", w["blocked"])
        self.assertIn("reusable workflow", r["blocked"])
        self.assertIn("job condition", c["blocked"])
        self.assertIsNone(s["blocked"])
        gaps = "\n".join(s["gaps"])
        for text in ("service containers", "secrets.TOKEN", "example/deploy", "pwsh", "condition"):
            self.assertIn(text, gaps)
        self.assertEqual([x["kind"] for x in s["steps"]], ["gap"] * 4)

    def test_include_key_missing_from_a_combo_does_not_crash(self):
        combos = local_ci.expand_matrix({"os": ["a"], "py": ["1"],
                                         "include": [{"os": "b"}, {"py": "2"}]}, [])
        self.assertEqual(combos, [{"os": "a", "py": "1"}, {"os": "b"}, {"py": "2"}])

    def test_second_setup_action_and_non_local_checkout_are_gaps(self):
        wf = ("jobs:\n  a:\n    runs-on: x\n    steps:\n"
              "      - uses: actions/setup-python@v5\n        with:\n          python-version: '3.12'\n"
              "      - uses: actions/setup-node@v4\n        with:\n          node-version: '20'\n"
              "      - uses: actions/checkout@v4\n        with:\n          repository: other/repo\n"
              "      - uses: actions/checkout@v4\n")
        p = self.plan(wf)[0]
        self.assertEqual((p["image"], p["source"]), ("docker.io/library/python:3.12-slim", "actions/setup-python@v5"))
        self.assertEqual([s["kind"] for s in p["steps"]], ["ok", "gap", "gap", "ok"])
        self.assertIn("not from this setup action", p["steps"][1]["why"])
        self.assertIn("another repository", p["steps"][2]["why"])

    def test_needs_order_and_job_filter(self):
        wf = ("jobs:\n  b:\n    needs: [a]\n    runs-on: x\n    container: alpine\n    steps: []\n"
              "  a:\n    runs-on: x\n    container: alpine\n    steps: []\n")
        self.assertEqual([p["id"] for p in self.plan(wf)], ["a", "b"])
        self.assertEqual([p["id"] for p in self.plan(wf, only=["b"])], ["b"])


class ConditionTests(unittest.TestCase):
    def test_conditions(self):
        known = {"github.event_name": "pull_request", "matrix.os": "linux"}
        cases = [
            (None, False, True), (None, True, False),
            ("${{ always() }}", True, True), ("failure()", True, True), ("failure()", False, False),
            ("!cancelled()", True, True), ("github.event_name != 'schedule'", False, True),
            ("github.event_name != 'schedule'", True, False),
            ("github.event_name == 'PULL_REQUEST' && matrix.os == 'linux'", False, True),
            ("(github.event_name == 'push' || matrix.os == 'mac') && always()", False, False),
            ("success() && !(matrix.os == 'win')", False, True), ("'it''s' == 'it''s'", False, True),
            ("false || true", False, True),
        ]
        for expr, failed, want in cases:
            self.assertIs(local_ci.cond(expr, known, failed), want, expr)

    def test_text_and_boolean_compare_as_numbers_like_github(self):
        # 'true' is not a number on GitHub, so it never equals true; the same goes for != .
        self.assertIs(local_ci.cond("'true' == true", {}), False)
        self.assertIs(local_ci.cond("'true' != true", {}), True)
        self.assertIs(local_ci.cond("'' == false", {}), True)
        self.assertIs(local_ci.cond("'Linux' == 'linux'", {"runner.os": "Linux"}), True)

    def test_unknown_is_none(self):
        for expr in ("github.ref == 'refs/heads/main'", "contains(github.ref, 'x')", "a ==", "(true",
                     "secrets.X != ''", "1 == 1"):
            self.assertIsNone(local_ci.cond(expr, {}), expr)

    def test_event_choice(self):
        wf = local_ci.load_yaml("jobs:\n  a:\n    if: github.event_name == 'push'\n    runs-on: x\n"
                                "    container: alpine\n    steps: []\n")
        self.assertIn("skipped by its condition", local_ci.plan_workflow(wf, None, {})[0]["blocked"])
        self.assertIsNone(local_ci.plan_workflow(wf, None, {}, {"github.event_name": "push"})[0]["blocked"])


class RunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, ".github", "workflows"))
        write(os.path.join(self.repo, "file.txt"), "x")
        self.engine = os.path.join(self.tmp, "fake-engine")
        write(self.engine, FAKE_ENGINE)
        os.chmod(self.engine, os.stat(self.engine).st_mode | stat.S_IEXEC)
        self.log = os.path.join(self.tmp, "engine.log")
        write(self.log, "")
        os.environ["FAKE_LOG"] = self.log
        os.environ.pop("FAKE_RUN_FAIL", None)
        os.environ.pop("FAKE_NO_SUDO", None)

    def run_wf(self, text, *extra):
        write(os.path.join(self.repo, ".github", "workflows", "ci.yml"), text)
        summ = os.path.join(self.tmp, "summary.md")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = local_ci.main(["run", "--repo", self.repo, "--engine", self.engine, "--summary", summ,
                                "--logs", os.path.join(self.tmp, "logs")] + list(extra))
        with open(self.log) as f, open(summ) as g:
            return rc, f.read(), g.read()

    def test_pass_runs_steps_and_cleans_up(self):
        rc, log, summ = self.run_wf(WORKFLOW)
        self.assertEqual(rc, 0)
        self.assertEqual(log.count("rm local-ci-"), 2)
        self.assertIn("exec wd=/work/sub user=root home=None greeting=hello 3.13 wrap=bash", log)
        self.assertIn("exec wd=/work user=root home=None greeting=hello 3.9 wrap=command", log)
        self.assertIn("| test (3.9) | python:3.9-slim | PASS |", summ)
        self.assertIn("Overall: **PASS**", summ)
        self.assertIn("not by GitHub Actions", summ)
        self.assertNotIn(self.repo + ":/work", log)
        self.assertIn("--security-opt label=disable", log)
        self.assertEqual(log.count("cleanup as 0"), 2)  # copy made deletable before removal
        self.assertNotIn("setup", log)  # container: jobs run as the image's own user, untouched
        self.assertNotIn("ran as root", summ)

    HOST_WF = "jobs:\n  h:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"

    def test_host_job_runs_as_root_with_sudo_and_says_so(self):
        rc, log, summ = self.run_wf(self.HOST_WF, "--image", "h=alpine")
        self.assertEqual(rc, 0)
        self.assertIn("setup sudo-shim", log)
        self.assertIn("user=root home=None", log)
        self.assertIn("1 step(s) ran as root", summ)
        self.assertIn("rerun with `--non-root`", summ)

    def test_non_root_runs_as_runner_user(self):
        rc, log, summ = self.run_wf(self.HOST_WF, "--image", "alpine", "--non-root")
        self.assertEqual(rc, 0)
        self.assertIn("setup runner-user", log)
        self.assertNotIn("sudo-shim", log)
        self.assertIn("user=1001:1001 home=/tmp/runner", log)
        self.assertIn("1 step(s) ran as user 1001 |", summ)
        self.assertNotIn("rerun with", summ)
        os.environ["FAKE_NO_SUDO"] = "1"
        _, _, summ = self.run_wf(self.HOST_WF, "--image", "alpine", "--non-root")
        self.assertIn("ran as user 1001, no sudo in image", summ)

    def test_workspace_read_only_mounts_repo(self):
        _, log, _ = self.run_wf(WORKFLOW, "--workspace", "ro", "--job", "test")
        self.assertIn(self.repo + ":/work:ro", log)
        self.assertNotIn("cleanup", log)  # never touch the real repo

    def test_failure_conditions_and_dependants(self):
        wf = ("jobs:\n  a:\n    runs-on: x\n    container: alpine\n    steps:\n"
              "      - run: echo soft; exit 7\n        continue-on-error: true\n"
              "      - run: echo hard; exit 7\n"
              "      - run: echo skipped-after-failure\n"
              "      - run: echo cleanup\n        if: ${{ always() }}\n"
              "      - run: echo on-failure\n        if: failure()\n"
              "  b:\n    needs: a\n    runs-on: x\n    container: alpine\n    steps:\n      - run: echo b\n")
        rc, log, summ = self.run_wf(wf)
        self.assertEqual(rc, 1)
        self.assertIn("script=echo soft", log)
        self.assertNotIn("skipped-after-failure", log)
        self.assertIn("script=echo cleanup", log)
        self.assertIn("script=echo on-failure", log)
        self.assertNotIn("script=echo b", log)
        self.assertIn("| a | alpine | FAIL |", summ)
        self.assertIn("needs job(s) that did not pass: a", summ)
        self.assertIn("output of: echo hard; exit 7", summ)

    def test_incomplete_when_something_is_skipped(self):
        wf = ("jobs:\n  a:\n    runs-on: x\n    container: alpine\n    steps:\n"
              "      - uses: example/thing@v1\n      - run: echo ok\n")
        rc, _, summ = self.run_wf(wf)
        self.assertEqual(rc, 2)
        self.assertIn("| a | alpine | INCOMPLETE |", summ)
        self.assertIn("example/thing@v1", summ)

    def test_job_condition_skipped_is_not_incomplete(self):
        wf = ("jobs:\n  a:\n    runs-on: x\n    container: alpine\n    steps:\n      - run: echo a\n"
              "  notify:\n    needs: a\n    if: failure()\n    runs-on: x\n    container: alpine\n"
              "    steps:\n      - run: echo notify\n")
        rc, log, summ = self.run_wf(wf)
        self.assertEqual(rc, 0)
        self.assertNotIn("script=echo notify", log)
        self.assertIn("| notify | alpine | SKIPPED |", summ)
        self.assertIn("Overall: **PASS**", summ)

    def test_skipped_need_does_not_count_as_failed_for_failure(self):
        # Reviewer repro: a passes, b is skipped by failure(), so c (failure() on b) must be skipped too.
        wf = ("jobs:\n  a:\n    runs-on: x\n    container: alpine\n    steps:\n      - run: echo a\n"
              "  b:\n    needs: a\n    if: failure()\n    runs-on: x\n    container: alpine\n"
              "    steps:\n      - run: echo b\n"
              "  c:\n    needs: b\n    if: failure()\n    runs-on: x\n    container: alpine\n"
              "    steps:\n      - run: echo c\n")
        rc, log, summ = self.run_wf(wf)
        self.assertEqual(rc, 0)
        self.assertNotIn("script=echo b", log)
        self.assertNotIn("script=echo c", log)
        self.assertIn("| b | alpine | SKIPPED |", summ)
        self.assertIn("| c | alpine | SKIPPED |", summ)
        self.assertIn("Overall: **PASS**", summ)

    def test_plain_job_after_skipped_need_is_skipped(self):
        wf = ("jobs:\n  a:\n    runs-on: x\n    container: alpine\n    steps:\n      - run: echo a\n"
              "  b:\n    needs: a\n    if: failure()\n    runs-on: x\n    container: alpine\n"
              "    steps:\n      - run: echo b\n"
              "  d:\n    needs: b\n    runs-on: x\n    container: alpine\n"
              "    steps:\n      - run: echo d\n")
        rc, log, summ = self.run_wf(wf)
        self.assertEqual(rc, 0)
        self.assertNotIn("script=echo d", log)
        self.assertIn("| d | alpine | SKIPPED |", summ)
        self.assertIn("Overall: **PASS**", summ)

    def test_always_job_runs_after_a_failure(self):
        wf = ("jobs:\n  a:\n    runs-on: x\n    container: alpine\n    steps:\n      - run: exit 7\n"
              "  cleanup:\n    needs: a\n    if: ${{ always() }}\n    runs-on: x\n    container: alpine\n"
              "    steps:\n      - run: echo cleanup\n")
        rc, log, summ = self.run_wf(wf)
        self.assertEqual(rc, 1)
        self.assertIn("script=echo cleanup", log)
        self.assertIn("| cleanup | alpine | PASS |", summ)

    def test_image_that_will_not_start(self):
        os.environ["FAKE_RUN_FAIL"] = "1"
        rc, log, summ = self.run_wf("jobs:\n  a:\n    runs-on: x\n    container: nope\n    steps:\n      - run: echo\n")
        self.assertEqual(rc, 2)
        self.assertIn("could not start docker.io/library/nope: Error: image not known", summ)
        self.assertIn("rm local-ci-", log)

    def test_ref_only_known_for_push(self):
        real = local_ci.local_branch
        local_ci.local_branch = lambda repo: "main"  # no git needed (slim images have none)
        self.addCleanup(setattr, local_ci, "local_branch", real)
        wf = ("jobs:\n  a:\n    runs-on: x\n    container: alpine\n    steps:\n"
              "      - run: echo not-main\n        if: github.ref != 'refs/heads/main'\n")
        rc, log, summ = self.run_wf(wf)
        self.assertEqual(rc, 2)  # pull_request: the merge ref is unknown, so the step is reported
        self.assertNotIn("not-main", log)
        self.assertIn("INCOMPLETE", summ)
        write(self.log, "")
        rc, log, _ = self.run_wf(wf, "--event", "push")
        self.assertEqual(rc, 0)  # push on main: decided locally, the step is skipped
        self.assertNotIn("not-main", log)

    def test_no_workflow_and_crashes_exit_3(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(local_ci.main(["plan", "--repo", self.repo]), 3)
            write(os.path.join(self.repo, ".github", "workflows", "ci.yml"), "jobs:\n  a: [1]\n")
            self.assertEqual(local_ci.main(["plan", "--repo", self.repo]), 3)

    def test_bad_workflow_is_an_error(self):
        write(os.path.join(self.repo, ".github", "workflows", "ci.yml"), "a: &x 1\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(local_ci.main(["run", "--repo", self.repo, "--engine", self.engine]), 3)

class LogRetentionTests(unittest.TestCase):
    DAY = 86400
    MB = 1024 * 1024

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.root = os.path.join(self.tmp, "local-ci-logs")
        os.makedirs(self.root)
        self.now = 1_800_000_000.0
        self.quiet = io.StringIO()

    def make_run(self, name, age_days, size=0, pid=None):
        """A run-* folder with a marker. pid None means a dead process (huge pid)."""
        d = os.path.join(self.root, name)
        os.makedirs(d)
        marker = os.path.join(d, local_ci.RUN_MARKER)
        with open(marker, "w") as f:
            f.write(str(pid if pid is not None else 999999999))
        if size:
            with open(os.path.join(d, "step.log"), "wb") as f:
                f.write(b"x" * size)
        t = self.now - age_days * self.DAY
        os.utime(marker, (t, t))
        os.utime(d, (t, t))
        return d

    def cull(self, days=30, mb=200, current=None):
        return local_ci.cull_logs(self.root, days, mb * self.MB if mb else 0,
                                  current=current, now=self.now, err=self.quiet)

    def exists(self, d):
        return os.path.isdir(d)

    def test_age_boundary(self):
        inside = self.make_run("run-a", 29.9)
        outside = self.make_run("run-b", 30.5)
        newest = self.make_run("run-c", 1)  # newest finished run is always kept
        self.cull(mb=0)
        self.assertTrue(self.exists(inside))
        self.assertFalse(self.exists(outside))
        self.assertTrue(self.exists(newest))

    def test_size_removes_oldest_first_until_under_cap(self):
        oldest = self.make_run("run-1", 5, size=3 * self.MB)
        middle = self.make_run("run-2", 4, size=3 * self.MB)
        newest = self.make_run("run-3", 1, size=3 * self.MB)
        self.cull(days=0, mb=7)   # total 9 MB > 7 MB: drop oldest only
        self.assertFalse(self.exists(oldest))
        self.assertTrue(self.exists(middle))
        self.assertTrue(self.exists(newest))

    def test_age_and_size_work_independently(self):
        old = self.make_run("run-old", 40, size=1000)
        recent_big = self.make_run("run-big", 2, size=5 * self.MB)
        newest = self.make_run("run-new", 1, size=1000)
        self.cull(days=30, mb=0)  # size limit off: only age applies
        self.assertFalse(self.exists(old))
        self.assertTrue(self.exists(recent_big))
        self.assertTrue(self.exists(newest))

    def test_current_live_and_newest_finished_survive_both_limits(self):
        current = self.make_run("run-current", 90, size=10 * self.MB)
        live = self.make_run("run-live", 90, size=10 * self.MB, pid=os.getpid())
        newest_finished = self.make_run("run-finished", 90, size=10 * self.MB)
        self.cull(days=30, mb=1, current=current)
        self.assertTrue(self.exists(current))
        self.assertTrue(self.exists(live))
        self.assertTrue(self.exists(newest_finished))

    def test_unrelated_and_unmarked_folders_untouched(self):
        plain = os.path.join(self.root, "run-no-marker")
        os.makedirs(plain)
        os.utime(plain, (self.now - 400 * self.DAY,) * 2)
        other = os.path.join(self.root, "notes")
        os.makedirs(other)
        os.utime(other, (self.now - 400 * self.DAY,) * 2)
        self.make_run("run-keep", 1)
        self.cull()
        self.assertTrue(self.exists(plain))
        self.assertTrue(self.exists(other))

    def test_symlink_is_not_followed_or_removed(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "keep.txt"), "w") as f:
            f.write("x")
        t = self.now - 400 * self.DAY
        os.utime(outside, (t, t))
        os.symlink(outside, os.path.join(self.root, "run-link"))
        self.make_run("run-old", 60)
        self.make_run("run-newest", 1)
        self.cull()
        self.assertTrue(os.path.isfile(os.path.join(outside, "keep.txt")))

    def test_symlinked_marker_is_not_trusted(self):
        target = os.path.join(self.tmp, "target.pid")
        with open(target, "w") as f:
            f.write("1")
        d = os.path.join(self.root, "run-fake")
        os.makedirs(d)
        os.symlink(target, os.path.join(d, local_ci.RUN_MARKER))
        self.make_run("run-newest", 1)
        self.cull(days=1)
        self.assertTrue(self.exists(d))

    def test_zero_turns_limits_off(self):
        old = self.make_run("run-old", 400, size=50 * self.MB)
        self.make_run("run-new", 1, size=50 * self.MB)
        self.cull(days=0, mb=0)
        self.assertTrue(self.exists(old))

    def test_logs_option_is_never_culled(self):
        given = os.path.join(self.tmp, "given-logs")
        os.makedirs(given)
        t = self.now - 400 * self.DAY
        os.utime(given, (t, t))
        with open(os.path.join(given, "step.log"), "w") as f:
            f.write("x")
        os.utime(os.path.join(given, "step.log"), (t, t))
        self.make_run("run-new", 1)
        # the --logs folder is outside the owned root, so a cull of the root cannot reach it
        self.cull()
        self.assertTrue(os.path.isfile(os.path.join(given, "step.log")))

    def test_new_run_logdir_is_owned_and_marked(self):
        d = local_ci.new_run_logdir(self.root)
        self.assertTrue(os.path.isfile(os.path.join(d, local_ci.RUN_MARKER)))
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        self.assertEqual(os.path.dirname(d), self.root)


if __name__ == "__main__":
    unittest.main()
