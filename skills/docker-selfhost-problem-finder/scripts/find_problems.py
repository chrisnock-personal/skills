#!/usr/bin/env python3
"""Find why a Docker, Podman or Compose app will not start or cannot be reached. Read-only.

Use saved output (--compose, --inspect, --logs, --df ...) or a live host (--live). A live run
executes only the fixed read-only commands listed in LIVE_COMMANDS; it never starts, stops, pulls,
removes or execs into anything. Exit codes: 0 nothing wrong in what was checked, 1 something
needs work, 2 wrong use, 3 something could not be checked (never reported as fine).
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model  # noqa: E402
import rules  # noqa: E402
from redact import Redactor  # noqa: E402

ENGINES = ("docker", "podman")
READ_SUBCOMMANDS = {"ps", "inspect", "logs", "image"}
HOST_COMMANDS = {("df", "-PT"), ("df", "-iPT"), ("uname", "-m"), ("getenforce",)}
ID = re.compile(r"^[0-9a-f]{12,64}$")
TIMEOUT = 30


def guard(argv):
    """Refuses any command that is not a read-only one. Only the subcommand position is checked:
    names and IDs that follow (an image called node, a container called rm) are arguments, not commands."""
    if not argv:
        raise ValueError("empty command")
    if argv[0] in ENGINES:
        if len(argv) < 2 or argv[1] not in READ_SUBCOMMANDS:
            raise ValueError("not a read-only engine command")
        if argv[1] == "image" and (len(argv) < 3 or argv[2] != "inspect"):
            raise ValueError("not a read-only image command")
        return argv
    if tuple(argv) in HOST_COMMANDS:
        return argv
    raise ValueError("command not on the read-only list")


def run(argv, merge_stderr=False):
    """Runs one guarded command without a shell. Returns (ok, text, error_text)."""
    guard(argv)
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT, check=False,
                              stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return False, "", "not installed"
    except subprocess.TimeoutExpired:
        return False, "", "timed out"
    text = proc.stdout + (proc.stderr if merge_stderr else "")
    return proc.returncode == 0, text, "" if proc.returncode == 0 else (proc.stderr or "failed").strip()


def live_read(engine, R, unchecked):
    """Reads containers, their images, logs, disk, CPU type and SELinux state. Records what failed."""
    data = {"containers": [], "image_arch": {}, "logs": {}, "disk": None, "inodes": None,
            "host_arch": None, "selinux": None}
    ok, ids_text, err = run([engine, "ps", "-a", "--no-trunc", "--format", "{{.ID}}"])
    if not ok:
        unchecked.append(rules._f(rules.UNCHECKED, "live state", engine, R.short(err or "could not list containers"),
                                  "the engine could not be read (not installed, or no permission to its socket)",
                                  "Run as a user that can read the engine, or pass saved output instead."))
        return data
    ids = [i.strip() for i in ids_text.split() if ID.match(i.strip())]
    if ids:
        ok, text, err = run([engine, "inspect"] + ids)
        if ok:
            data["containers"] = model.containers_from_inspect(text)
            for c in data["containers"]:
                c["read_live"] = True  # folder labels are read on this computer only for these (#30)
        else:
            unchecked.append(rules._f(rules.UNCHECKED, "live state", engine, R.short(err), "inspect failed", ""))
    images = sorted({c["image"] for c in data["containers"] if c["image"]})
    if images:
        ok, text, _ = run([engine, "image", "inspect"] + images)
        if ok:
            try:
                data["image_arch"] = model.images_from_inspect(text, "image data")
            except model.InputError:
                pass
    for c in data["containers"]:
        if not c["arch"] and c["image"] in data["image_arch"]:
            c["arch"] = data["image_arch"][c["image"]]
        ok, text, _ = run([engine, "logs", "--tail", "300", c["id"]], merge_stderr=True)
        if ok and text.strip():
            data["logs"][c["name"]] = text
    for argv, key in ((("df", "-PT"), "disk"), (("df", "-iPT"), "inodes")):
        ok, text, _ = run(list(argv))
        if ok:
            data[key] = model.parse_df(text)
    ok, text, _ = run(["uname", "-m"])
    if ok:
        data["host_arch"] = text.strip()
    ok, text, _ = run(["getenforce"])
    if ok:
        data["selinux"] = text.strip()
    return data


def parse_args(argv):
    p = argparse.ArgumentParser(description="Find why a Docker, Podman or Compose app will not start or be reached. Read-only.")
    p.add_argument("--compose", help="compose file (YAML), or `docker compose config --format json` output")
    p.add_argument("--env-file", help=".env file next to the compose file; only names are read, values never printed")
    p.add_argument("--inspect", action="append", default=[], help="saved `docker inspect` / `podman inspect` JSON (repeatable)")
    p.add_argument("--image-inspect", action="append", default=[], help="saved image inspect JSON, for CPU type (repeatable)")
    p.add_argument("--logs", action="append", default=[], metavar="NAME=FILE", help="saved logs for one container (repeatable)")
    p.add_argument("--ps", help="saved `docker ps -a --format json` output, to list containers that were not inspected")
    p.add_argument("--df", help="saved `df -PT` output (plain `df -P` also works)")
    p.add_argument("--df-inodes", help="saved `df -iPT` output")
    p.add_argument("--host-arch", help="host CPU type, such as x86_64 or aarch64 (from `uname -m`)")
    p.add_argument("--selinux", choices=["Enforcing", "Permissive", "Disabled"], help="SELinux mode (from `getenforce`)")
    p.add_argument("--live", action="store_true", help="read the local engine with read-only commands only")
    p.add_argument("--engine", choices=ENGINES, help="engine for --live (default: docker if installed, else podman)")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("-o", "--output", help="write the report to a NEW file (never overwrites)")
    args = p.parse_args(argv)
    if not (args.compose or args.inspect or args.live):
        p.error("give --compose, --inspect or --live")
    if args.logs and not args.inspect and not args.live:
        p.error("--logs needs --inspect or --live")
    return args


def read_file(path, what, R, unchecked):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        unchecked.append(rules._f(rules.UNCHECKED, what, os.path.basename(path), "file could not be read"))
        return None


def build(args):
    R, unchecked = Redactor(), []
    env_names = set(os.environ)
    dotenv = set()
    env_path = args.env_file or (os.path.join(os.path.dirname(os.path.abspath(args.compose)), ".env") if args.compose else None)
    if env_path and os.path.isfile(env_path):
        text = read_file(env_path, "env file", R, unchecked)
        if text is not None:
            dotenv = model.env_file_names(text)
            for line in text.splitlines():
                if "=" in line and not line.lstrip().startswith("#"):
                    name, _, value = line.partition("=")
                    R.learn_env(name.replace("export ", "").strip(), value.strip().strip("\"'"))
    env_names |= dotenv
    m = {"containers": [], "compose": None, "disk": None, "inodes": None, "host_arch": args.host_arch,
         "selinux": args.selinux}
    if args.compose:
        text = read_file(args.compose, "compose file", R, unchecked)
        if text is not None:
            m["compose"] = model.compose_from_text(text, os.path.basename(args.compose), dotenv)
            for svc in m["compose"]["services"].values():
                for k, v in svc["env"].items():
                    R.learn_env(k, v)
            for ref in m["compose"]["refs"]:
                if ref["var"] in os.environ:
                    R.learn_env(ref["var"], os.environ[ref["var"]])
    for path in args.inspect:
        text = read_file(path, "inspect output", R, unchecked)
        if text is None:
            continue
        try:
            found = model.containers_from_inspect(text, os.path.basename(path))
        except model.InputError as e:
            unchecked.append(rules._f(rules.UNCHECKED, "inspect output", os.path.basename(path), str(e)))
            continue
        m["containers"] += found
    for path in args.image_inspect:
        text = read_file(path, "image inspect output", R, unchecked)
        if text is None:
            continue
        try:
            arch = model.images_from_inspect(text, os.path.basename(path))
        except model.InputError as e:
            unchecked.append(rules._f(rules.UNCHECKED, "image inspect output", os.path.basename(path), str(e)))
            continue
        for c in m["containers"]:
            if not c["arch"] and c["image"] in arch:
                c["arch"] = arch[c["image"]]
    logs, given = {}, set()
    for item in args.logs:
        name, sep, path = item.partition("=")
        if not sep:
            unchecked.append(rules._f(rules.UNCHECKED, "logs", item[:40], "use NAME=FILE"))
            continue
        given.add(name)
        text = read_file(path, "logs", R, unchecked)
        if text is not None and text.strip():
            logs[name] = text
    if args.live:
        engine = args.engine or ("docker" if shutil.which("docker") else "podman")
        live = live_read(engine, R, unchecked)
        m["containers"] += [c for c in live["containers"] if c["name"] not in {x["name"] for x in m["containers"]}]
        for name, text in live["logs"].items():
            logs.setdefault(name, text)
        m["disk"], m["inodes"] = m["disk"] or live["disk"], m["inodes"] or live["inodes"]
        m["host_arch"] = m["host_arch"] or live["host_arch"]
        m["selinux"] = m["selinux"] or live["selinux"]
    if args.df:
        t = read_file(args.df, "df", R, unchecked)
        m["disk"] = model.parse_df(t) if t is not None else None
    if args.df_inodes:
        t = read_file(args.df_inodes, "df -i", R, unchecked)
        m["inodes"] = model.parse_df(t) if t is not None else None
    for c in m["containers"]:
        c["logs"] = logs.get(c["name"])
        if c["logs"] is None and c["service"] in logs:
            c["logs"] = logs[c["service"]]
    # Unknown --logs keys match no container or service, so they are never used: say so.
    names = {c["name"] for c in m["containers"]} | {c["service"] for c in m["containers"]}
    for key in sorted(given - names):
        unchecked.append(rules._f(rules.UNCHECKED, "logs", key,
                                  "no container or service has this name, so this log was not used",
                                  "--logs keys must be container names (or service names)",
                                  "Rename the key to a container name from `docker ps -a`, or remove it."))
    if args.ps:
        t = read_file(args.ps, "ps output", R, unchecked)
        if t is not None:
            try:
                listed = model.names_from_ps(t)
            except model.InputError as e:
                listed = []
                unchecked.append(rules._f(rules.UNCHECKED, "ps output", os.path.basename(args.ps), str(e)))
            seen = {c["name"] for c in m["containers"]}
            for name, state in listed:
                if name not in seen:
                    unchecked.append(rules._f(rules.UNCHECKED, "container state", name,
                                              "listed by ps (state: %s) but no inspect data was given" % (state or "unknown"),
                                              "", "Add its `docker inspect` output with --inspect."))
    for c in m["containers"]:  # inspect and live containers alike
        for k, v in c["env"].items():
            R.learn_env(k, v)
    findings = rules.check_all(m, R, env_names)
    findings += unchecked
    for f in findings:  # redact the text fields only; keys and structure stay as they are
        for key in ("subject", "evidence", "cause", "fix"):
            f[key] = R(f[key])
    order = {rules.WORK: 0, rules.UNCHECKED: 1, rules.FINE: 2}
    findings.sort(key=lambda f: order[f["status"]])
    return R, m, findings


def render(findings, m):
    counts = {s: sum(1 for f in findings if f["status"] == s) for s in (rules.WORK, rules.UNCHECKED, rules.FINE)}
    lines = ["# Docker and self-hosting problem check", "",
             "**Read-only: nothing was started, stopped, changed or pulled.**", "",
             "Containers read: %d. Findings: %d need work, %d could not be checked, %d fine "
             "(counts are findings, not containers; one container can give several)." %
             (len(m["containers"]), counts[rules.WORK], counts[rules.UNCHECKED], counts[rules.FINE]), ""]
    for f in findings:
        lines.append("- **[%s] %s**: %s" % (f["status"].upper(), f["check"], f["subject"]))
        if f["evidence"]:
            lines.append("  - Evidence: %s" % f["evidence"])
        if f["cause"]:
            lines.append("  - Likely cause: %s" % f["cause"])
        if f["fix"]:
            lines.append("  - Smallest fix: %s" % f["fix"])
    return "\n".join(lines) + "\n"


def exit_code(findings):
    if any(f["status"] == rules.WORK for f in findings):
        return 1
    if any(f["status"] == rules.UNCHECKED for f in findings):
        return 3
    return 0


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        R, m, findings = build(args)
    except (ValueError, RecursionError, MemoryError, OSError) as e:
        # Malformed input (for example JSON nested too deeply) exits 2 with one line, not a traceback (#37).
        print("error: the input could not be read (%s)" % (e.__class__.__name__,), file=sys.stderr)
        return 2
    if args.json:
        text = json.dumps({"findings": findings}, indent=2)
    else:
        text = render(findings, m)
    if args.output:
        try:
            with open(args.output, "x", encoding="utf-8") as fh:
                fh.write(text)
        except FileExistsError:
            print("Not written: the file already exists. Choose a new name.", file=sys.stderr)
            return 2
    print(text, end="")
    return exit_code(findings)


if __name__ == "__main__":
    sys.exit(main())
