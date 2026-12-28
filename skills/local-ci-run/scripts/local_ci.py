#!/usr/bin/env python3
"""Run a GitHub Actions workflow's jobs locally in podman or docker. Stdlib only.

Exit codes: 0 pass, 1 a step failed, 2 incomplete (something was not run), 3 error.
"""
import argparse, collections, itertools, json, os, posixpath, re, shutil, subprocess, sys, tempfile, time, uuid

from workflow_yaml import YamlError, load_yaml


EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
FIXED = {"github.workspace": "/work", "runner.os": "Linux", "runner.arch": "X64", "runner.temp": "/tmp"}


def subst(text, ctx, missing):
    def rep(m):
        e = m.group(1)
        if e in FIXED:
            return FIXED[e]
        p = e.split(".", 1)
        if len(p) == 2 and p[0] in ("matrix", "env") and p[1] in ctx.get(p[0], {}):
            return str(ctx[p[0]][p[1]])
        missing.append(e)
        return m.group(0)
    return EXPR.sub(rep, str(text))


def expand_matrix(m, missing):
    if not m:
        return [{}]
    if not isinstance(m, dict):
        missing.append("matrix " + str(m))
        return [{}]
    base = {k: v for k, v in m.items() if k not in ("include", "exclude")}
    for k, v in base.items():
        if not isinstance(v, list):
            missing.append("matrix.%s = %s" % (k, v))
            return [{}]
    keys = list(base)
    combos = [dict(zip(keys, vals)) for vals in itertools.product(*(base[k] for k in keys))] if keys else []
    for ex in m.get("exclude") or []:
        combos = [c for c in combos if not all(str(c.get(k)) == str(v) for k, v in ex.items())]
    orig = list(combos)  # as on GitHub, include extends only the original combinations
    for inc in m.get("include") or []:
        hits = [c for c in orig if all(str(c.get(k)) == str(v) for k, v in inc.items() if k in base)]
        for c in hits:
            c.update({k: v for k, v in inc.items() if k not in base})
        if not hits:
            combos.append(dict(inc))
    return combos or [{}]


SETUP = {"actions/setup-python": ("python-version", "python:{}-slim"),
         "actions/setup-node": ("node-version", "node:{}-slim"),
         "actions/setup-go": ("go-version", "golang:{}")}
HARMLESS = ("actions/cache", "actions/upload-artifact")
SUDO_SHIM = ('command -v sudo >/dev/null || { printf \'#!/bin/sh\\nwhile [ "${1#-}" != "$1" ]; do shift; done\\n'
             'exec "$@"\\n\' > /usr/local/bin/sudo && chmod 755 /usr/local/bin/sudo; }')
RUNNER = ('grep -q "^[^:]*:[^:]*:1001:" /etc/passwd || echo "runner:x:1001:1001::/tmp/runner:/bin/sh" >> /etc/passwd; '
          '[ -d /etc/sudoers.d ] && echo "#1001 ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/local-ci; command -v sudo')
NONROOT = 'mkdir -p "$HOME"; export PATH="$HOME/.local/bin:$PATH"; '
def gh_number(x):
    """GitHub's conversion for a comparison of unlike types: true=1, false=0, '' and null=0, other text=NaN."""
    if isinstance(x, bool):
        return 1.0 if x else 0.0
    if x is None or x == "":
        return 0.0
    if isinstance(x, (int, float)):
        return float(x)
    try:
        return float(str(x).strip())
    except ValueError:
        return float("nan")


def gh_equal(a, b):
    """Two strings compare ignoring case. Any other mix compares as numbers, so 'true' == true is false (NaN)."""
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    return gh_number(a) == gh_number(b)


TOK = re.compile(r"\s*(?:'((?:[^']|'')*)'|(==|!=|&&|\|\||!|\(|\))|([A-Za-z_][\w.-]*)(\(\))?)")
STATUS = {"success": lambda f, ok: not f and ok, "always": lambda f, ok: True,
          "failure": lambda f, ok: f, "cancelled": lambda f, ok: False}
STATUS_CALL = re.compile(r"\b(?:success|always|failure|cancelled)\s*\(")


def has_status(expr):
    """True when an if: expression uses a status function, which needs the job results first."""
    return bool(expr is not None and STATUS_CALL.search(str(expr)))
WRAP = {"default": 'if command -v bash >/dev/null 2>&1; then exec bash -e -c "$LOCAL_CI_SCRIPT";'
                   ' else exec sh -e -c "$LOCAL_CI_SCRIPT"; fi',
        "bash": 'exec bash --noprofile --norc -eo pipefail -c "$LOCAL_CI_SCRIPT"',
        "sh": 'exec sh -e -c "$LOCAL_CI_SCRIPT"',
        "python": 'exec python -c "$LOCAL_CI_SCRIPT"'}


def norm_image(img):
    img = img.replace("docker://", "")
    first = img.split("/")[0]
    if "/" not in img:
        return "docker.io/library/" + img
    if "." not in first and ":" not in first and first != "localhost":
        return "docker.io/" + img
    return img


def cond(expr, known, failed=False, all_pass=True):
    """Evaluate a simple if: expression: 'strings', true/false, known names, == != ! && || ( ),
    success() always() failure() cancelled(). failed: something upstream FAILED (failure() is true).
    all_pass: every need PASSED (success() and the implied success of a plain expression need it;
    a skipped need makes success() false without making failure() true). Returns True/False, or None."""
    if expr is None:
        return not failed and all_pass
    text, toks, pos, status = EXPR.sub(lambda m: m.group(1), str(expr)).strip(), [], 0, False
    while pos < len(text):
        m = TOK.match(text, pos)
        if not m or m.end() == pos:
            return None
        pos, (lit, op, name, call) = m.end(), m.groups()
        if lit is not None:
            toks.append(lit.replace("''", "'"))
        elif op:
            toks.append((op,))
        elif call and name in STATUS:
            status = True
            toks.append(STATUS[name](failed, all_pass))
        elif name in ("true", "false"):
            toks.append(name == "true")
        elif name in known and not call:
            toks.append(known[name])
        else:
            return None
    toks.append(("end",))
    i = [0]

    def nxt(take=False):
        t = toks[i[0]]
        i[0] += take
        return t[0] if isinstance(t, tuple) else None

    def unary():
        if nxt() == "!":
            nxt(True)
            return not unary()
        if nxt() == "(":
            nxt(True)
            v = either()
            if nxt(True) != ")":
                raise ValueError
            return v
        if nxt():
            raise ValueError
        i[0] += 1
        return toks[i[0] - 1]

    def compare():
        v = unary()
        while nxt() in ("==", "!="):
            op, w = nxt(True), unary()
            v = gh_equal(v, w) == (op == "==")
        return v

    def both():
        v = compare()
        while nxt() == "&&":
            nxt(True)
            v = compare() and bool(v)
        return bool(v)

    def either():
        v = both()
        while nxt() == "||":
            nxt(True)
            v = both() or v
        return v
    try:
        v = either()
        if nxt() != "end":
            return None
    except (ValueError, IndexError):
        return None
    return bool(v) if status else (not failed and all_pass and bool(v))


def plan_job(jid, job, wf, combo, images, known):
    """Work out the image and steps for one job and matrix combination."""
    missing = []
    ctx = {"matrix": combo, "env": {}}
    p = {"id": jid, "image": None, "source": "", "steps": [], "blocked": None, "gaps": [], "notes": []}

    def add_env(src):
        for k, v in (src or {}).items():
            miss = []
            val = subst(v, ctx, miss)
            if miss:
                p["notes"].append("env %s not set: needs %s" % (k, ", ".join(miss)))
                p["gaps"].append(p["notes"][-1])
            else:
                ctx["env"][k] = val
    add_env(wf.get("env"))
    add_env(job.get("env"))
    name = subst(job.get("name") or jid, ctx, missing)
    if combo and not job.get("name"):
        name += " (" + ", ".join(str(v) for v in combo.values()) + ")"
    p["name"] = name
    defaults = dict(((wf.get("defaults") or {}).get("run") or {}), **((job.get("defaults") or {}).get("run") or {}))
    cont = job.get("container")
    if isinstance(cont, dict):
        add_env(cont.get("env"))
        cont = cont.get("image")
    if cont:
        p["image"], p["source"] = norm_image(subst(cont, ctx, missing)), "container:"
    elif jid in images or "" in images:
        p["image"], p["source"] = norm_image(images.get(jid) or images[""]), "--image"
    else:
        for st in job.get("steps") or []:
            key, tmpl = SETUP.get(str(st.get("uses", "")).split("@")[0], (None, None))
            ver = (st.get("with") or {}).get(key) if key else None
            if ver:
                p["image"], p["source"] = norm_image(tmpl.format(subst(ver, ctx, missing))), st["uses"]
                break
    runs_on = json.dumps(job.get("runs-on")).lower()
    if "windows" in runs_on or "macos" in runs_on:
        p["blocked"] = "needs a %s runner" % ("Windows" if "windows" in runs_on else "macOS")
    elif "uses" in job:
        p["blocked"] = "calls a reusable workflow (%s)" % job["uses"]
    elif has_status(job.get("if")):
        # failure()/always() depend on the needs' results: decide after they run.
        p["if"], p["known"] = job.get("if"), known
    elif cond(job.get("if"), known) is None:
        p["blocked"] = "job condition not evaluated locally: " + str(job.get("if"))
    elif not cond(job.get("if"), known):
        p["blocked"] = "skipped by its condition: " + str(job.get("if"))
    elif not p["image"]:
        p["blocked"] = "no container image; pass --image %s=IMAGE (or --image IMAGE for all such jobs)" % jid
    if job.get("services"):
        p["notes"].append("service containers are not started: " + ", ".join(job["services"]))
        p["gaps"].append(p["notes"][-1])
    for n, st in enumerate(job.get("steps") or [], 1):
        step_missing = []
        label = st.get("name") or st.get("uses") or str(st.get("run", "")).strip().split("\n")[0][:60] or "step %d" % n
        sknown = dict(known, **{"matrix." + k: v for k, v in combo.items()})
        sknown.update({"env." + k: v for k, v in ctx["env"].items()})
        s = {"name": subst(label, ctx, step_missing), "kind": "gap", "why": "", "if": st.get("if"), "known": sknown,
             "continue": str(st.get("continue-on-error", "false")).lower() == "true"}
        uses = str(st.get("uses", "")).split("@")[0]
        if cond(s["if"], sknown) is None:
            s["why"] = "condition not evaluated locally: " + str(st.get("if"))
        elif uses == "actions/checkout":
            with_ = st.get("with") or {}
            if with_.get("repository") or with_.get("path"):
                s["why"] = "checkout of another repository or into a sub-path is not covered"
            else:
                s["kind"], s["why"] = "ok", "the workspace is your local repo"
        elif uses in SETUP:
            if p["source"] == st["uses"]:
                s["kind"], s["why"] = "ok", "chose the job image"
            else:
                s["why"] = "the job image came from %s, not from this setup action" % (p["source"] or "elsewhere")
        elif uses.startswith(HARMLESS):
            s["kind"], s["why"] = "ok", "not needed for a local result"
        elif uses:
            s["why"] = "actions from the marketplace are not run (%s)" % st["uses"]
        elif "run" in st:
            shell = st.get("shell") or defaults.get("shell") or "default"
            env = dict(ctx["env"])
            for k, v in (st.get("env") or {}).items():
                env[k] = subst(v, {"matrix": combo, "env": env}, step_missing)
            s.update(script=subst(st["run"], {"matrix": combo, "env": env}, step_missing), env=env,
                     wd=subst(st.get("working-directory") or defaults.get("working-directory") or ".", ctx, step_missing))
            if shell not in WRAP:
                s["why"] = "shell %r is not supported" % shell
            elif step_missing:
                s["why"] = "needs values only GitHub has: " + ", ".join(sorted(set(step_missing)))
            else:
                s["kind"], s["shell"] = "run", shell
        else:
            s["why"] = "step has neither run: nor uses:"
        if s["kind"] == "gap":
            p["gaps"].append("%s: %s" % (s["name"], s["why"]))
        p["steps"].append(s)
    if missing and not p["blocked"]:
        p["blocked"] = "needs values only GitHub has: " + ", ".join(sorted(set(missing)))
    return p


def plan_workflow(wf, only, images, known=None):
    known = known or {"github.event_name": "pull_request"}
    jobs = wf.get("jobs") or {}
    order, seen = [], set()

    def visit(j, path=()):
        if j in seen or j not in jobs or j in path:
            return
        needs = jobs[j].get("needs") or []
        for n in [needs] if isinstance(needs, str) else needs:
            visit(n, path + (j,))
        seen.add(j)
        order.append(j)
    for j in jobs:
        visit(j)
    out = []
    for jid in order:
        job = jobs[jid]
        if only and jid not in only:
            continue
        missing = []
        for combo in expand_matrix((job.get("strategy") or {}).get("matrix"), missing):
            p = plan_job(jid, job, wf, combo, images, known)
            if missing and not p["blocked"]:
                p["blocked"] = "matrix not expanded locally: " + "; ".join(missing)
            needs = job.get("needs") or []
            p["needs"] = [needs] if isinstance(needs, str) else needs
            out.append(p)
    return out


def _stream(cmd, logf, verbose):
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    tail = collections.deque(maxlen=30)
    for line in proc.stdout:
        logf.write(line)
        tail.append(line)
        if verbose:
            sys.stdout.write(line)
    return proc.wait(), "".join(tail)


# ---- step-log retention -------------------------------------------------
# Default step logs live in one folder this tool owns, one "run-*" folder per run.
# Each run folder holds a marker file (run.pid) so culling never touches anything else.
RUN_MARKER = "run.pid"
DEFAULT_LOG_DAYS = 30
DEFAULT_LOG_MAX_MB = 200


def log_root():
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "local-ci-logs")


def new_run_logdir(root):
    os.makedirs(root, mode=0o700, exist_ok=True)
    name = "run-%s-%s" % (time.strftime("%Y%m%d-%H%M%S"), uuid.uuid4().hex[:8])
    path = os.path.join(root, name)
    os.makedirs(path, mode=0o700)
    with open(os.path.join(path, RUN_MARKER), "w") as f:
        f.write(str(os.getpid()))
    return path


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except (OSError, ValueError):
        return False
    return True


def _tree_size(path):
    total = 0
    for dp, _dns, fns in os.walk(path, followlinks=False):
        for f in fns:
            try:
                total += os.lstat(os.path.join(dp, f)).st_size
            except OSError:
                pass
    return total


def cull_logs(root, days, max_bytes, current=None, now=None, err=sys.stderr):
    """Remove old run log folders under root. days/max_bytes of 0 turn that limit off.
    Keeps: the current run, any run whose process is still alive, and the newest finished run.
    Removes folders older than `days` first, then the oldest while the total is over `max_bytes`.
    Only run-* folders with a regular marker file are touched; symlinks are never followed."""
    if (days <= 0 and max_bytes <= 0) or not os.path.isdir(root) or os.path.islink(root):
        return []
    now = time.time() if now is None else now
    cur = os.path.abspath(current) if current else None
    runs = []
    for name in os.listdir(root):
        path = os.path.join(root, name)
        marker = os.path.join(path, RUN_MARKER)
        if not name.startswith("run-") or os.path.islink(path) or not os.path.isdir(path):
            continue
        if os.path.islink(marker) or not os.path.isfile(marker):
            continue  # not made by this tool
        try:
            with open(marker) as f:
                pid = int(f.read().strip())
        except (OSError, ValueError):
            pid = 0
        runs.append({"path": path, "mtime": os.lstat(marker).st_mtime, "size": _tree_size(path),
                     "protected": os.path.abspath(path) == cur or (pid > 0 and _pid_alive(pid))})
    finished = [r for r in runs if not r["protected"]]
    if finished:
        finished.sort(key=lambda r: r["mtime"])
        finished[-1]["protected"] = True  # keep the newest finished run
    removed = []

    def drop(r, why):
        try:
            shutil.rmtree(r["path"])
        except OSError as e:
            print("log cull: could not remove %s: %s" % (r["path"], e), file=err)
            return False
        print("log cull: removed %s (%d bytes, %s)" % (r["path"], r["size"], why), file=err)
        runs.remove(r)
        removed.append(r["path"])
        return True

    candidates = sorted((r for r in runs if not r["protected"]), key=lambda r: r["mtime"])
    if days > 0:
        for r in list(candidates):
            if r["mtime"] < now - days * 86400 and drop(r, "older than %d days" % days):
                candidates.remove(r)
    if max_bytes > 0:
        total = sum(r["size"] for r in runs)
        for r in candidates:
            if total <= max_bytes:
                break
            if drop(r, "over the %d MB size limit" % (max_bytes // (1024 * 1024))):
                total -= r["size"]
    return removed


def run_job(p, a, engine, repo, logdir):
    tmp = None
    ws = repo
    if a.workspace == "copy":
        tmp = tempfile.mkdtemp(prefix="local-ci-")
        ws = os.path.join(tmp, "work")
        shutil.copytree(repo, ws, symlinks=True, ignore=shutil.ignore_patterns(
            "node_modules", ".venv", "venv", ".tox", "__pycache__"))
        for d, dirs, files in os.walk(ws):  # writable by any user id in the container
            for x in [d] + [os.path.join(d, f) for f in files]:
                if not os.path.islink(x):
                    os.chmod(x, os.stat(x).st_mode | 0o666 | (0o111 if os.path.isdir(x) else 0))
    cname = "local-ci-" + uuid.uuid4().hex[:10]
    mount = ws + ":/work" + (":ro" if a.workspace == "ro" else "")
    r = subprocess.run([engine, "run", "-d", "--rm", "--name", cname, "--security-opt", "label=disable",
                        "-v", mount, "-w", "/work", "--entrypoint", "sleep", p["image"], "86400"],
                       capture_output=True, text=True)
    try:
        if r.returncode:
            err = (r.stderr.strip().splitlines() or ["unknown error"])[-1]
            p["result"], p["note"] = "NOT RUN", "could not start %s: %s" % (p["image"], err)
            return
        host = p["source"] != "container:"
        user = ["--user", "1001:1001"] if host and a.non_root else []
        if host and not user:  # GitHub runners have sudo; give root a pass-through one if missing
            subprocess.run([engine, "exec", cname, "sh", "-c", SUDO_SHIM], capture_output=True)
        sudo = "" if not user or not subprocess.run([engine, "exec", cname, "sh", "-c", RUNNER],
                                                    capture_output=True).returncode else ", no sudo in image"
        failed, ran = False, 0
        logpath = os.path.join(logdir, re.sub(r"[^\w.-]+", "_", p["name"]) + ".log")
        with open(logpath, "w") as logf:
            for s in p["steps"]:
                if s["kind"] != "run":
                    continue
                if not cond(s["if"], s["known"], failed):
                    continue
                wd = posixpath.normpath(posixpath.join("/work", s["wd"]))
                cmd = [engine, "exec", "-w", wd] + user
                env = dict(s["env"], CI="true", LOCAL_CI="1", GITHUB_WORKSPACE="/work", RUNNER_OS="Linux",
                           LOCAL_CI_SCRIPT=s["script"], **({"HOME": "/tmp/runner"} if user else {}))
                for k, v in env.items():
                    cmd += ["-e", "%s=%s" % (k, v)]
                print("::: %s / %s" % (p["name"], s["name"]), file=sys.stderr)
                logf.write("\n::: %s\n" % s["name"])
                logf.flush()
                wrap = (NONROOT if user else "") + WRAP[s["shell"]]
                rc, tail = _stream(cmd + [cname, "sh", "-c", wrap], logf, a.verbose)
                ran += 1
                if rc and not s["continue"]:
                    failed = True
                    p.setdefault("failures", []).append((s["name"], rc, tail))
        p["log"] = logpath
        p["note"] = "%d step(s) ran%s" % (ran, (" as user 1001" + sudo if user else " as root") if host else "")
        p["result"] = "FAIL" if failed else ("INCOMPLETE" if p["gaps"] else "PASS")
    finally:
        if tmp and not r.returncode:  # files made by other container users must stay deletable by us
            subprocess.run([engine, "exec", "--user", "0", cname, "chmod", "-R", "a+rwX", "/work"],
                           capture_output=True)
        subprocess.run([engine, "rm", "-f", cname], capture_output=True)
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def git_info(repo):
    def g(*args):
        try:
            r = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
        except OSError:
            return ""
        return r.stdout.strip() if r.returncode == 0 else ""
    head = g("rev-parse", "--short", "HEAD")
    if not head:
        return "a folder with no git commit (or no git)"
    return "commit `%s`%s" % (head, " plus uncommitted changes" if g("status", "--porcelain") else "")


def summary(plans, wfname, wfpath, info, engine_ver, mode):
    lines = ["### Local CI run", "",
             "Workflow `%s` (`%s`) on %s. Engine: %s. Workspace: %s." % (wfname, wfpath, info, engine_ver, mode), "",
             "| Job | Image | Result | Notes |", "|---|---|---|---|"]
    for p in plans:
        img = (p["image"] or "none").replace("docker.io/library/", "")
        lines.append("| %s | %s | %s | %s |" % (p["name"], img, p["result"], p.get("note", "").replace("|", "/")))
    gaps = ["- %s: %s" % (p["name"], g) for p in plans for g in p["gaps"]]
    if gaps:
        lines += ["", "**Not covered locally:**"] + gaps
    for p in plans:
        for name, rc, tail in p.get("failures", []):
            lines += ["", "**%s / %s failed (exit %d), last lines:**" % (p["name"], name, rc), "```", tail.rstrip(), "```"]
    if any(" as root" in p.get("note", "") for p in plans):
        lines += ["", "Jobs without `container:` ran as root here; GitHub runs them as a normal user with sudo. "
                  "If a test depends on that, rerun with `--non-root`."]
    results = {p["result"] for p in plans}
    overall = "FAIL" if "FAIL" in results else ("INCOMPLETE" if results - {"PASS", "SKIPPED"} else "PASS")
    lines += ["", "Overall: **%s**. Run locally in containers, not by GitHub Actions." % overall]
    return "\n".join(lines) + "\n", overall


def local_branch(repo):
    if not shutil.which("git"):
        return ""
    return subprocess.run(["git", "-C", repo, "branch", "--show-current"], capture_output=True, text=True).stdout.strip()


def find_workflow(repo, given):
    if given:
        return given
    d = os.path.join(repo, ".github", "workflows")
    files = sorted(f for f in os.listdir(d) if f.endswith((".yml", ".yaml"))) if os.path.isdir(d) else []
    if len(files) != 1:
        raise SystemExit("error: pick a workflow with --workflow (found: %s)" % (", ".join(files) or "none"))
    return os.path.join(d, files[0])


def main(argv=None):
    try:
        return _main(argv)
    except SystemExit as e:
        if isinstance(e.code, str):
            print(e.code, file=sys.stderr)
            return 3
        raise
    except Exception as e:  # a crash must never read as FAIL (exit 1)
        print("error: local_ci crashed: %r" % e, file=sys.stderr)
        return 3


def _main(argv=None):
    ap = argparse.ArgumentParser(description="Run a GitHub Actions workflow's container jobs locally.")
    ap.add_argument("command", choices=["plan", "run"])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--workflow", help="default: the only file in .github/workflows")
    ap.add_argument("--job", action="append", help="only this job id (repeatable)")
    ap.add_argument("--image", action="append", default=[], help="[JOB=]IMAGE for jobs with no container")
    ap.add_argument("--workspace", choices=["copy", "ro", "rw"], default="copy",
                    help="copy (default): a throwaway copy; ro/rw: mount your folder")
    ap.add_argument("--engine", help="default: podman, else docker")
    ap.add_argument("--summary", help="also write the Markdown summary here")
    ap.add_argument("--logs", help="step log folder (default: a new run folder under the tool's log folder)")
    ap.add_argument("--log-days", type=int, default=DEFAULT_LOG_DAYS,
                    help="delete run log folders older than this many days (0 = no age limit; default %d)" % DEFAULT_LOG_DAYS)
    ap.add_argument("--log-max-mb", type=int, default=DEFAULT_LOG_MAX_MB,
                    help="keep run log folders under this total size in MB (0 = no size limit; default %d)" % DEFAULT_LOG_MAX_MB)
    ap.add_argument("--non-root", action="store_true", help="run jobs without container: as user 1001, like GitHub")
    ap.add_argument("--event", default="pull_request", help="github.event_name for if: conditions")
    ap.add_argument("-v", "--verbose", action="store_true", help="show step output live")
    a = ap.parse_args(argv)
    repo = os.path.abspath(a.repo)
    wfpath = find_workflow(repo, a.workflow)
    try:
        with open(wfpath if os.path.isabs(wfpath) else os.path.join(repo, wfpath)) as f:
            wf = load_yaml(f.read())
    except (OSError, YamlError) as e:
        print("error: %s: %s" % (wfpath, e), file=sys.stderr)
        return 3
    if not isinstance(wf, dict) or not isinstance(wf.get("jobs"), dict):
        print("error: %s has no jobs" % wfpath, file=sys.stderr)
        return 3
    images = dict(i.split("=", 1) if "=" in i else ("", i) for i in a.image)
    known = {"github.event_name": a.event, "runner.os": "Linux"}
    br = local_branch(repo)
    if br and a.event == "push":  # on pull_request, github.ref is the PR merge ref: unknown here
        known.update({"github.ref_name": br, "github.ref": "refs/heads/" + br})
    elif br and a.event == "pull_request":
        known["github.head_ref"] = br
    plans = plan_workflow(wf, a.job, images, known)
    relpath = os.path.relpath(os.path.abspath(os.path.join(repo, wfpath)), repo)
    if a.command == "plan":
        for p in plans:
            print("job %s: %s" % (p["id"], p["name"]))
            print("  " + ("NOT RUN: " + p["blocked"] if p["blocked"] else "image: %s (from %s)" % (p["image"], p["source"])))
            for n, s in enumerate(p["steps"], 1):
                how = "run (%s shell)" % s["shell"] if s["kind"] == "run" else (
                    "skip, " + s["why"] if s["kind"] == "ok" else "NOT COVERED, " + s["why"])
                print("  %d. %s: %s" % (n, s["name"], how))
            for g in p["notes"]:
                print("  note: " + g)
        return 0
    engine = a.engine or shutil.which("podman") or shutil.which("docker")
    if not engine:
        print("error: neither podman nor docker was found", file=sys.stderr)
        return 3
    ver = subprocess.run([engine, "--version"], capture_output=True, text=True).stdout.strip() or engine
    root = log_root()
    if a.logs:
        logdir = a.logs
        os.makedirs(logdir, exist_ok=True)
        cull_logs(root, a.log_days, a.log_max_mb * 1024 * 1024)
    else:
        logdir = new_run_logdir(root)
        cull_logs(root, a.log_days, a.log_max_mb * 1024 * 1024, current=logdir)
    status, chain = {}, {}  # chain: this job or one of its needs (transitively) FAILED
    for p in plans:
        needs = [n for n in p["needs"] if n in status]
        res = {n: status[n] for n in needs}
        unknown = [n for n in needs if res[n] not in ("PASS", "FAIL", "SKIPPED")]
        upstream_failed = any(res[n] == "FAIL" or chain.get(n) for n in needs)
        all_pass = all(res[n] == "PASS" for n in needs)
        bad = [n for n in needs if res[n] != "PASS"]
        if unknown and not p["blocked"]:
            # A need is NOT RUN or INCOMPLETE: we cannot tell what this job would do, so say so.
            p["blocked"] = "needs job(s) without a known result: " + ", ".join(unknown)
        if "if" in p and not unknown:
            v = cond(p["if"], p["known"], failed=upstream_failed, all_pass=all_pass)
            if v is None:
                p["blocked"] = p["blocked"] or "job condition not evaluated locally: " + str(p["if"])
            elif not v:
                p["result"], p["note"] = "SKIPPED", "skipped by its condition: " + str(p["if"])
                status[p["id"]], chain[p["id"]] = "SKIPPED", upstream_failed
                continue
            else:
                bad = []  # always()/failure() decided it runs: failed needs no longer block
        elif "if" not in p and bad and not unknown and all(res[n] == "SKIPPED" for n in bad):
            # No if: a job whose needs were all skipped is skipped too (GitHub does the same).
            p["result"], p["note"] = "SKIPPED", "needs job(s) skipped: " + ", ".join(bad)
            status[p["id"]], chain[p["id"]] = "SKIPPED", upstream_failed
            continue
        if bad and not p["blocked"]:
            p["blocked"] = "needs job(s) that did not pass: " + ", ".join(bad)
        if p["blocked"]:
            p["result"], p["note"] = "NOT RUN", p["blocked"]
        else:
            run_job(p, a, engine, repo, logdir)
        status[p["id"]] = p["result"]
        chain[p["id"]] = upstream_failed or p["result"] == "FAIL"
    text, overall = summary(plans, wf.get("name") or relpath, relpath, git_info(repo), ver, a.workspace)
    print(text)
    print("Step logs: " + logdir, file=sys.stderr)
    if a.summary:
        with open(a.summary, "w") as f:
            f.write(text)
    return {"PASS": 0, "FAIL": 1}.get(overall, 2)


if __name__ == "__main__":
    sys.exit(main())
