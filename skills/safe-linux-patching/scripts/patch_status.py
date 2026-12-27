#!/usr/bin/env python3
"""Read-only patch status report for apt, dnf and zypper hosts.

Lists pending updates (security vs other), held/locked/excluded packages,
and whether a reboot or service restarts are needed. It never installs,
removes or reboots anything. Package metadata is not refreshed unless
--refresh is given.

Exit codes: 0 up to date, reboot known not needed, no restarts pending,
1 needs attention (updates, reboot needed or unknown, restarts),
2 usage error, 3 could not check.

Python 3.9+, stdlib only. Works when piped over SSH:
    ssh host 'sudo -n python3 - --json' < patch_status.py
"""
import argparse
import glob
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET

SEVERITY_ORDER = ["", "none", "low", "moderate", "important", "critical"]
KERNEL_RE = re.compile(r"^(kernel|kernel-core|kernel-default|linux-image-.*)$")


class Host:
    """Thin access layer so tests can swap in fixtures."""

    def run(self, cmd):
        env = dict(os.environ, LC_ALL="C", LANG="C")
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               universal_newlines=True, env=env, timeout=600)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 127, str(exc)
        return p.returncode, p.stdout

    def read(self, path):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return None

    def glob(self, pattern):
        return glob.glob(pattern)

    def which(self, name):
        return shutil.which(name) is not None

    def uname(self):
        return os.uname().release

    def is_root(self):
        return os.geteuid() == 0

    def hostname(self):
        return socket.gethostname()


# ---------- generic helpers ----------

def parse_os_release(text):
    out = {}
    for line in (text or "").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def detect_family(osr, host):
    ids = (osr.get("ID", "") + " " + osr.get("ID_LIKE", "")).lower().split()
    if any(i in ids for i in ("debian", "ubuntu")) and host.which("apt-get"):
        return "apt"
    if any(i in ids for i in ("fedora", "rhel", "centos")) and host.which("dnf"):
        return "dnf"
    if any(i.startswith(("suse", "opensuse", "sles", "sle")) for i in ids) and host.which("zypper"):
        return "zypper"
    for fam, tool in (("apt", "apt-get"), ("dnf", "dnf"), ("zypper", "zypper")):
        if host.which(tool):
            return fam
    return None


def natural_key(s):
    return [(0, int(t), "") if t.isdigit() else (1, 0, t) for t in re.findall(r"\d+|\D+", s)]


def kernel_status(host):
    running = host.uname()
    found = [os.path.basename(p)[len("vmlinuz-"):] for p in host.glob("/boot/vmlinuz-*")]
    if not found:
        found = [p.split("/")[-2] for p in host.glob("/usr/lib/modules/*/vmlinuz")]
    found = [k for k in found if k and "rescue" not in k]
    if not found:
        return {"running": running, "latest_installed": None, "newer_installed": None}
    latest = max(found, key=natural_key)
    # A running kernel missing from /boot (containers, removed package) is "unknown".
    newer = (latest != running) if running in found else None
    return {"running": running, "latest_installed": latest, "newer_installed": newer}


def worse(a, b):
    a, b = (a or "").lower(), (b or "").lower()
    ia = SEVERITY_ORDER.index(a) if a in SEVERITY_ORDER else 0
    ib = SEVERITY_ORDER.index(b) if b in SEVERITY_ORDER else 0
    return a if ia >= ib else b


def split_nevra(nevra):
    """'openssl-1:3.5.10-1.el9_9.x86_64' -> (name, arch, '1:3.5.10-1.el9_9')."""
    base, _, arch = nevra.rpartition(".")
    parts = base.rsplit("-", 2)
    if len(parts) != 3:
        return base, arch, ""
    return parts[0], arch, parts[1] + "-" + parts[2]


def update(name, arch="", current="", available="", kind="other", severity="", advisory="", source=""):
    return {"name": name, "arch": arch, "current": current, "available": available,
            "kind": kind, "severity": severity, "advisory": advisory, "source": source,
            "kernel": bool(KERNEL_RE.match(name))}


# ---------- apt ----------

APT_INST = re.compile(r"^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) (.*?) \[([^\]]+)\]\)")


def parse_apt_sim(text):
    updates, sections, cur = [], {"kept": [], "phased": []}, None
    for line in (text or "").splitlines():
        if line.startswith("The following "):
            low = line.lower()
            cur = "kept" if "kept back" in low else "phased" if "phasing" in low else None
            continue
        if cur and line.startswith("  "):
            sections[cur].extend(line.split())
            continue
        cur = None
        m = APT_INST.match(line)
        if m:
            name, current, avail, pockets, arch = m.groups()
            security = any(p.strip().endswith("-security") for p in pockets.split(","))
            u = update(name, arch, current or "", avail, "security" if security else "other",
                       source=pockets)
            u["new"] = current is None
            updates.append(u)
    return updates, sections["kept"], sections["phased"]


def parse_needrestart(text):
    kv, services = {}, []
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, v = (x.strip() for x in line.split(":", 1))
        if k == "NEEDRESTART-SVC":
            services.append(v)
        else:
            kv[k] = v
    ksta = kv.get("NEEDRESTART-KSTA")
    # needrestart: 0 = unknown or failed to detect, 1 = no pending upgrade,
    # 2 = ABI-compatible upgrade pending, 3 = version upgrade pending.
    reboot = {"1": False, "2": True, "3": True}.get(ksta)
    return reboot, services, kv


def check_apt(host, rep, refresh):
    if refresh:
        rc, out = host.run(["apt-get", "-qq", "update"])
        if rc:
            rep["warnings"].append("apt-get update failed: " + out.strip()[-200:])
    sim = ["apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade"]
    rc, out = host.run(sim)
    if rc:
        rep["warnings"].append("apt-get -s upgrade failed: " + out.strip()[-200:])
        return False
    ups, kept, phased = parse_apt_sim(out)
    rc2, out2 = host.run(sim[:-1] + ["-o", "APT::Get::Always-Include-Phased-Updates=true", "upgrade"])
    if rc2 == 0:
        have = {u["name"] for u in ups}
        phased = sorted(set(phased) | {u["name"] for u in parse_apt_sim(out2)[0]
                                       if u["name"] not in have})
    rep["updates"], rep["kept_back"], rep["phased"] = ups, kept, phased
    rc, out = host.run(["apt-mark", "showhold"])
    if rc == 0:
        rep["held"] = [x for x in out.split() if x]
    flag = host.read("/var/run/reboot-required")
    if flag is not None:
        pkgs = (host.read("/var/run/reboot-required.pkgs") or "").split()
        rep["reboot"]["required"] = True
        rep["reboot"]["reasons"].append("/var/run/reboot-required" + (" (" + ", ".join(pkgs) + ")" if pkgs else ""))
    if host.which("needrestart"):
        _, out = host.run(["needrestart", "-b", "-r", "l"])
        reboot, services, kv = parse_needrestart(out)
        if reboot is not None:
            if rep["reboot"]["required"] is None:
                rep["reboot"]["required"] = reboot
            if reboot:
                rep["reboot"]["reasons"].append("needrestart: running kernel %s, expected %s"
                                                % (kv.get("NEEDRESTART-KCUR"), kv.get("NEEDRESTART-KEXP")))
        elif rep["reboot"]["required"] is None:
            rep["warnings"].append("needrestart gave no reboot verdict: reboot status unknown")
        rep["services_to_restart"] = services
    else:
        rep["warnings"].append("needrestart not installed: service restarts not checked")
    return True


# ---------- dnf ----------

def parse_dnf_check_upgrade(text):
    rows, pending = [], ""
    for line in (text or "").splitlines():
        if line.startswith(("Obsoleting", "Security:", "Last metadata")):
            if line.startswith("Obsoleting"):
                break
            continue
        if not line.strip():
            continue
        if pending and not line[:1].isspace():
            # A bare word followed by an unindented row is a header
            # (dnf5 prints "Upgrades"), not a wrapped package name.
            pending = ""
        if line.startswith(" ") and not pending:
            continue
        parts = (pending + " " + line).split() if pending else line.split()
        if len(parts) == 1:
            pending = parts[0]
            continue
        pending = ""
        if len(parts) >= 3 and "." in parts[0]:
            name, _, arch = parts[0].rpartition(".")
            rows.append(update(name, arch, available=parts[1], source=parts[2]))
    return rows


def parse_dnf5_advisories(text):
    data = json.loads(text or "[]")
    if not isinstance(data, list):
        # An object (e.g. an error payload) is not advisory data: raise so the
        # caller can fall back to updateinfo instead of crashing.
        raise ValueError("dnf5 advisory JSON is not a list")
    out = {}
    for a in data:
        if not isinstance(a, dict):
            raise ValueError("dnf5 advisory entry is not an object")
        name, arch, _ = split_nevra(a.get("nevra", ""))
        _merge_adv(out, (name, arch), a.get("type", ""), a.get("severity", ""), a.get("name", ""))
    return out


def parse_dnf4_updateinfo(text):
    out = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        adv, kind, nevra = parts
        sev = ""
        if kind.endswith("Sec.") or kind == "security":
            sev = kind.split("/")[0] if "/" in kind else ""
            kind = "security"
        name, arch, _ = split_nevra(nevra)
        _merge_adv(out, (name, arch), kind, sev, adv)
    return out


def _merge_adv(out, key, kind, sev, adv):
    sev = "" if (sev or "").lower() == "none" else sev
    old = out.get(key)
    if old is None or (kind == "security" and old[0] != "security") or \
            (kind == old[0] and worse(sev, old[1]) != (old[1] or "").lower()):
        out[key] = (kind, sev, adv)


def parse_dnf_excludes(text):
    out, key = [], None
    for line in (text or "").splitlines():
        if line[:1].isspace() and key:
            out.extend(x for x in re.split(r"[\s,]+", line) if x)
            continue
        key = None
        m = re.match(r"^\s*(exclude|excludepkgs)\s*=\s*(.*)$", line)
        if m:
            key = m.group(1)
            out.extend(x for x in re.split(r"[\s,]+", m.group(2)) if x)
    return out


CACHE_ONLY = "Cache-only enabled but no cache"


def check_dnf(host, rep, refresh):
    base = ["dnf", "-q"] + ([] if refresh else ["-C"])
    if refresh:
        rc, out = host.run(["dnf", "-q", "makecache"])
        if rc:
            rep["warnings"].append("dnf makecache failed: " + out.strip()[-200:])
    rc, out = host.run(base + ["check-upgrade"])
    if rc not in (0, 100):
        rep["warnings"].append("dnf check-upgrade failed (try --refresh): " + out.strip()[-200:])
        return False
    ups = parse_dnf_check_upgrade(out) if rc == 100 else []
    rc, out = host.run(base + ["advisory", "list", "--updates", "--json"])
    try:
        adv = parse_dnf5_advisories(out) if rc == 0 else None
    except ValueError:
        adv = None
    if adv is None:
        rc, out = host.run(base + ["updateinfo", "list", "--updates"])
        adv = parse_dnf4_updateinfo(out) if rc == 0 else {}
        if rc:
            rep["warnings"].append("no advisory data: security updates cannot be told apart")
        elif ups and not adv and out.strip():
            # dnf5 prints five columns here, which this reader does not take: say so, do not file them as "other" silently.
            rep["warnings"].append("advisory list is in a format this tool does not read: security updates may show as other")
    for u in ups:
        kind, sev, aid = adv.get((u["name"], u["arch"]), ("other", "", ""))
        u.update(kind="security" if kind == "security" else "other", severity=sev, advisory=aid)
    if ups:
        rc, out = host.run(["rpm", "-q", "--qf", "%{NAME}.%{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n"]
                           + sorted({u["name"] + "." + u["arch"] for u in ups}))
        cur = dict(l.split(" ", 1) for l in out.splitlines() if l.count(" ") == 1)
        for u in ups:
            v = cur.get(u["name"] + "." + u["arch"], "")
            u["current"] = v[2:] if v.startswith("0:") else v
    rep["updates"] = ups
    held = []
    for conf in ["/etc/dnf/dnf.conf"] + sorted(host.glob("/etc/yum.repos.d/*.repo")):
        held += ["exclude:" + x for x in parse_dnf_excludes(host.read(conf))]
    # versionlock and needs-restarting run without -C: a normal user has no dnf cache,
    # and -C turns that into an error that looks like "reboot needed".
    rc, out = host.run(["dnf", "-q", "versionlock", "list"])
    if rc == 0:
        held += ["versionlock:" + l.strip() for l in out.splitlines()
                 if l.strip() and not l.startswith("#") and "=" not in l]
    elif "No such command" not in out:
        rep["warnings"].append("dnf versionlock list failed: held packages not checked")
    rep["held"] = held
    rc, out = host.run(["dnf", "-q", "needs-restarting", "-r"])
    if rc in (0, 1) and "No such command" not in out:
        if rc == 1 and CACHE_ONLY in out:
            # The cache error is rc 1 too: it says nothing about reboots.
            rep["warnings"].append("dnf needs-restarting -r could not check reboot status: " + " ".join(out.split())[:200])
        else:
            rep["reboot"]["required"] = rep["reboot"]["required"] or rc == 1
            if rc == 1:
                rep["reboot"]["reasons"].append("dnf needs-restarting -r: " + " ".join(out.split())[:200])
        rc, out = host.run(["dnf", "-q", "needs-restarting", "-s"])
        if rc == 0:
            rep["services_to_restart"] = [l.strip() for l in out.splitlines() if l.strip()]
        else:
            rep["warnings"].append("dnf needs-restarting -s failed: services not checked")
    else:
        rep["warnings"].append("dnf needs-restarting unavailable (install dnf-utils / dnf-plugins-core)")
    return True


# ---------- zypper ----------

def _zypper_xml(text):
    start = (text or "").find("<?xml")
    return ET.fromstring(text[start:]) if start >= 0 else None


def parse_zypper_updates(text):
    root = _zypper_xml(text)
    out = []
    for u in root.iter("update") if root is not None else []:
        if u.get("kind") == "package":
            src = u.find("source")
            out.append(update(u.get("name", ""), u.get("arch", ""), u.get("edition-old", ""),
                              u.get("edition", ""), source=src.get("alias", "") if src is not None else ""))
    return out


def parse_zypper_patches(text):
    root = _zypper_xml(text)
    out = []
    for u in root.iter("update") if root is not None else []:
        if u.get("kind") == "patch" and u.get("status", "needed") == "needed":
            out.append({"id": u.get("name", ""), "category": u.get("category", ""),
                        "severity": u.get("severity", ""), "restart": u.get("restart") == "true",
                        "summary": (u.findtext("summary") or "").strip()})
    return out


def parse_zypper_locks(text):
    out = []
    for line in (text or "").splitlines():
        cols = [c.strip() for c in line.split("|")]
        if len(cols) >= 2 and cols[0].isdigit():
            out.append(cols[1])
    return out


def check_zypper(host, rep, refresh):
    z = ["zypper", "--non-interactive", "--xmlout"] + ([] if refresh else ["--no-refresh"])
    if refresh:
        rc, out = host.run(["zypper", "--non-interactive", "refresh"])
        if rc:
            rep["warnings"].append("zypper refresh failed: " + out.strip()[-200:])
    rc, out = host.run(z + ["list-updates"])
    if rc:
        rep["warnings"].append("zypper list-updates failed: " + out.strip()[-200:])
        return False
    rep["updates"] = parse_zypper_updates(out)
    rc, out = host.run(z + ["list-patches"])
    patches = parse_zypper_patches(out) if rc == 0 else []
    if rc != 0:
        # "0 security patches" would be a false all clear: say it is unknown (#35).
        rep["patches_unknown"] = True
        rep["warnings"].append("zypper list-patches failed (exit %d): security patches could not be checked" % rc)
    rep["patches"] = patches
    if any(p["restart"] for p in patches):
        rep["warnings"].append("a pending patch needs a reboot once applied")
    rc, out = host.run(["zypper", "--no-refresh", "locks"])
    if rc == 0:
        rep["held"] = parse_zypper_locks(out)
    rc, out = host.run(["zypper", "needs-rebooting"])
    if rc in (0, 102):
        rep["reboot"]["required"] = rep["reboot"]["required"] or rc == 102
        if rc == 102:
            rep["reboot"]["reasons"].append("zypper needs-rebooting")
    else:
        rep["warnings"].append("zypper needs-rebooting unavailable")
    rc, out = host.run(["zypper", "ps", "--print", "%s"])
    if rc == 0:
        rep["services_to_restart"] = sorted({l.strip() for l in out.splitlines() if l.strip()})
    else:
        rep["warnings"].append("zypper ps failed (needs lsof): services not checked")
    return True


# ---------- report ----------

def collect(host, refresh=False):
    osr = parse_os_release(host.read("/etc/os-release"))
    fam = detect_family(osr, host)
    rep = {"host": host.hostname(), "os": osr.get("PRETTY_NAME", ""), "family": fam,
           "refreshed": refresh, "updates": [], "patches": [], "kept_back": [], "phased": [],
           "held": [], "reboot": {"required": None, "reasons": []}, "services_to_restart": [],
           "kernel": kernel_status(host), "warnings": [], "ok": False}
    if not host.is_root():
        rep["warnings"].append("not root: some checks may be incomplete")
    if fam is None:
        rep["warnings"].append("no supported package manager (apt, dnf, zypper)")
        return finish(rep)
    rep["ok"] = {"apt": check_apt, "dnf": check_dnf, "zypper": check_zypper}[fam](host, rep, refresh)
    k = rep["kernel"]
    if k["newer_installed"]:
        rep["reboot"]["required"] = True
        rep["reboot"]["reasons"].append("running kernel %s, newer installed %s"
                                        % (k["running"], k["latest_installed"]))
    return finish(rep)


def finish(rep):
    ups = rep["updates"]
    rep["counts"] = {
        "updates": len(ups),
        "security": sum(u["kind"] == "security" for u in ups),
        "kernel": sum(u["kernel"] for u in ups),
        "security_patches": sum(p["category"] == "security" for p in rep["patches"]),
        "held": len(rep["held"]), "kept_back": len(rep["kept_back"]),
    }
    return rep


def exit_code(rep):
    if not rep["ok"]:
        return 3
    c = rep["counts"]
    unexpected_kept = set(rep["kept_back"]) - set(rep["held"])  # held ones are kept back on purpose
    pending = c["updates"] or c["security_patches"] or unexpected_kept
    # An unknown reboot answer is not an all clear: exit 1 so a fleet summary
    # cannot mistake it for a clean host.
    attention = pending or rep["services_to_restart"] or rep["reboot"]["required"] is not False or rep.get("patches_unknown")
    return 1 if attention else 0


def yesno(v):
    return "unknown" if v is None else "yes" if v else "no"


def render_text(rep):
    c, out = rep["counts"], []
    out.append("%s  %s  [%s]" % (rep["host"], rep["os"] or "?", rep["family"] or "?"))
    out.append("updates: %d (security %d, kernel %d)%s" % (
        c["updates"], c["security"], c["kernel"],
        "  security patches: %s" % ("unknown" if rep.get("patches_unknown") else c["security_patches"]) if rep["family"] == "zypper" else ""))
    for u in sorted(rep["updates"], key=lambda u: (u["kind"] != "security", u["name"])):
        out.append(("  %-9s %-32s %s -> %s %s" % (u["kind"], u["name"], u["current"] or "-",
                                                  u["available"], u["severity"])).rstrip())
    for p in rep["patches"]:
        out.append(("  patch %-28s %-11s %-9s %s" % (p["id"], p["category"], p["severity"], p["summary"])).rstrip())
    for label, key in (("kept back", "kept_back"), ("phased (not yet offered)", "phased"),
                       ("held/locked/excluded", "held"), ("services to restart", "services_to_restart")):
        if rep[key]:
            out.append("%s: %s" % (label, ", ".join(rep[key])))
    k = rep["kernel"]
    out.append("kernel: running %s, newest installed %s" % (k["running"], k["latest_installed"] or "unknown"))
    out.append("reboot needed: %s%s" % (yesno(rep["reboot"]["required"]),
                                        " (" + "; ".join(rep["reboot"]["reasons"]) + ")"
                                        if rep["reboot"]["reasons"] else ""))
    for w in rep["warnings"]:
        out.append("warning: " + w)
    return "\n".join(out)


def summarize(paths):
    rows = [("HOST", "FAMILY", "UPDATES", "SECURITY", "HELD", "REBOOT", "SERVICES", "WARN")]
    worst = 0
    for p in paths:
        try:
            with open(p, encoding="utf-8") as fh:
                r = json.load(fh)
            n = (lambda v: str(v)) if r["ok"] else (lambda v: "?")  # could not check
            security = "?" if r.get("patches_unknown") else n(r["counts"]["security"] + r["counts"]["security_patches"])
            rows.append((r["host"], r["family"] or "?", n(r["counts"]["updates"]),
                         security,
                         str(r["counts"]["held"]), yesno(r["reboot"]["required"]),
                         str(len(r["services_to_restart"])), str(len(r["warnings"]))))
            worst = max(worst, exit_code(r))
        except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
            # A report that is not a JSON object (for example a list) is bad input, not a crash (#37).
            rows.append((os.path.basename(p), "ERROR", "-", "-", "-", "-", "-", type(exc).__name__))
            worst = 3
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() for r in rows), worst


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only patch status (apt, dnf, zypper).")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--refresh", action="store_true",
                    help="refresh package metadata first (network; changes the metadata cache only)")
    ap.add_argument("--summarize", nargs="+", metavar="FILE", help="table from saved --json reports")
    args = ap.parse_args(argv)
    if args.summarize:
        table, code = summarize(args.summarize)
        print(table)
        return code
    rep = collect(Host(), refresh=args.refresh)
    print(json.dumps(rep, indent=2, sort_keys=True) if args.json else render_text(rep))
    return exit_code(rep)


if __name__ == "__main__":
    sys.exit(main())
