#!/usr/bin/env python3
"""Find the largest packet that crosses a path, where bigger ones vanish, and MTU mismatches on this host.

Read-only. It sends ICMP echo requests with the don't-fragment bit set
(ping -M do), reads interface MTUs from sysfs and the default route from
/proc/net/route, then prints findings and recommended fixes. It never
changes an interface, route, firewall or sysctl. Linux with iputils ping.
Python 3.9+ standard library only.

Exit codes: 0 no fault found, 1 fault or mismatch found, 2 usage error,
3 the probe could not run (no ping, or the target does not answer ICMP echo).
"""
import argparse
import json
import os
import re
import subprocess
import sys

IP_ICMP_HEADERS = 28          # 20-byte IPv4 header + 8-byte ICMP header
TCP_IP_HEADERS = 40           # 20-byte IPv4 header + 20-byte TCP header, no options
MIN_MTU, MAX_MTU = 576, 9000
TARGET = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,252}\Z")  # \Z: "$" would accept a trailing newline
SILENT_RETRIES = 2            # a lost reply is retried before a size is called a black hole
# Typical overhead added by encapsulation over an IPv4 underlay (bytes).
OVERHEAD = {"wg": 60, "vxlan": 50, "gre": 24, "ipip": 20, "sit": 20}
OVERLAY_PREFIXES = ("wg", "vxlan", "gre", "ipip", "sit", "ip6tnl", "tun", "tap", "flannel",
                    "cilium", "weave")
PROBLEM, NOTE = "PROBLEM", "note"


# ---------- one probe
def run_ping(target, payload, timeout):
    """Send one echo request with DF set. Return (exit code, combined output)."""
    cmd = ["ping", "-4", "-n", "-M", "do", "-c", "1", "-W", str(timeout), "-s", str(payload), target]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          universal_newlines=True, timeout=timeout + 10)
    return proc.returncode, proc.stdout


def classify(rc, text):
    """Map one ping result to ('ok'|'local_too_big'|'icmp_too_big'|'silent'|'error', mtu)."""
    m = re.search(r"local error: message too long, mtu=(\d+)", text)
    if m:
        return "local_too_big", int(m.group(1))
    if re.search(r"Message too long", text):  # kernel refused: interface MTU or cached path MTU
        return "local_too_big", None
    m = re.search(r"[Ff]rag\w* needed.*?mtu\s*=\s*(\d+)", text)
    if m:
        return "icmp_too_big", int(m.group(1))
    if re.search(r"[Ff]rag\w* needed", text):
        return "icmp_too_big", None
    if rc == 0:
        return "ok", None
    if re.search(r"unknown host|Name or service not known|Operation not permitted|Permission denied|"
                 r"Network is unreachable|No route to host", text):
        return "error", text.strip().splitlines()[-1] if text.strip() else "ping failed"
    return "silent", None


# ---------- search
def search(probe, max_payload):
    """Binary-search the largest payload that gets an echo reply.

    probe(size) returns (kind, mtu). Once a router has sent ICMP "fragmentation
    needed", the kernel caches that MTU for the destination and later probes fail
    locally, so the advertised MTU is kept and reported as the path limit.
    """
    def probe_retrying(size):
        kind, mtu = probe(size)
        for _ in range(SILENT_RETRIES):
            if kind != "silent":
                break
            kind, mtu = probe(size)
        return kind, mtu

    first = probe_retrying(0)
    if first[0] != "ok":
        return {"reachable": False, "error": first[0] == "error",
                "reason": first[1] or first[0] if first[0] == "error" else first[0]}
    seen = {"icmp_mtu": None, "local_refusal": False}

    def check(size):
        kind, mtu = probe_retrying(size)
        if kind == "icmp_too_big" and mtu:
            seen["icmp_mtu"] = mtu if seen["icmp_mtu"] is None else min(seen["icmp_mtu"], mtu)
        if kind == "local_too_big":
            seen["local_refusal"] = True
        return kind, mtu

    lo, hi = 0, max_payload
    top = check(hi)
    if top[0] == "error":
        return {"reachable": False, "error": True, "reason": top[1] or "ping failed"}
    if top[0] == "ok":
        return {"reachable": True, "largest_ok": hi, "first_fail": None, "fail_kind": None,
                "fail_mtu": None, "icmp_mtu": None, "local_refusal": False}
    fail_kind, fail_mtu = top
    while hi - lo > 1:
        mid = (lo + hi) // 2
        kind, mtu = check(mid)
        if kind == "error":
            return {"reachable": False, "error": True, "reason": mtu or "ping failed"}
        if kind == "ok":
            lo = mid
        else:
            hi, fail_kind, fail_mtu = mid, kind, mtu
    if seen["icmp_mtu"] is not None:
        fail_kind, fail_mtu = "icmp_too_big", seen["icmp_mtu"]
    return {"reachable": True, "largest_ok": lo, "first_fail": hi, "fail_kind": fail_kind,
            "fail_mtu": fail_mtu, "icmp_mtu": seen["icmp_mtu"], "local_refusal": seen["local_refusal"]}


# ---------- local host
def interface_mtus(sys_net):
    out = {}
    for name in sorted(os.listdir(sys_net)):
        try:
            with open(os.path.join(sys_net, name, "mtu")) as fh:
                out[name] = int(fh.read().strip())
        except (OSError, ValueError):
            continue
    return out


def default_route_iface(proc_route):
    try:
        with open(proc_route) as fh:
            lines = fh.read().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        if len(fields) > 1 and fields[1] == "00000000":
            return fields[0]
    return None


def bridge_members(sys_net, name):
    brif = os.path.join(sys_net, name, "brif")
    try:
        return sorted(os.listdir(brif))
    except OSError:
        return []


def _phys_underlay(mtus, default_iface):
    """Return (iface, mtu) for the underlying non-overlay interface."""
    if default_iface and not default_iface.startswith(OVERLAY_PREFIXES):
        return default_iface, mtus.get(default_iface)
    candidates = [(n, m) for n, m in mtus.items() if n != "lo" and not n.startswith(OVERLAY_PREFIXES)]
    if not candidates:
        return None, None
    return max(candidates, key=lambda item: item[1])


def local_checks(sys_net, proc_route):
    findings = []
    try:
        mtus = interface_mtus(sys_net)
    except OSError as exc:
        mtus = {}
        findings.append((NOTE, "could not read interface MTUs from %s (%s): local MTU checks skipped"
                         % (sys_net, exc.strerror or exc)))
    underlay = default_route_iface(proc_route)
    base = mtus.get(underlay) if underlay else None
    phys_iface, phys_mtu = _phys_underlay(mtus, underlay)
    for name, mtu in mtus.items():
        if name.startswith(OVERLAY_PREFIXES) and phys_mtu and name != phys_iface:
            over = next((v for k, v in OVERHEAD.items() if name.startswith(k)), None)
            if over is None:
                findings.append((NOTE, "%s MTU %d: encapsulation overhead unknown; check the tunnel's own "
                                 "MTU setting against %s (MTU %d)" % (name, mtu, phys_iface, phys_mtu)))
            elif mtu > phys_mtu - over:
                findings.append((PROBLEM, "%s MTU %d is above %s MTU %d minus %d bytes of overhead "
                                 "(%d): packets get dropped or fragmented" % (name, mtu, phys_iface,
                                                                             phys_mtu, over, phys_mtu - over)))
        for member in bridge_members(sys_net, name):
            mm = mtus.get(member)
            if mm is not None and mm != mtu:
                findings.append((PROBLEM, "bridge %s MTU %d differs from member %s MTU %d: frames larger "
                                 "than the smaller one are dropped" % (name, mtu, member, mm)))
    return {"interfaces": mtus, "default_route": underlay, "underlay_mtu": base,
            "findings": findings}


# ---------- report
def path_mtu(largest_ok):
    return largest_ok + IP_ICMP_HEADERS


def build_findings(result, local):
    out = list(local["findings"])
    if not result["reachable"]:
        if result.get("error"):
            out.append((PROBLEM, "the probe failed (%s): cannot measure the path" %
                        result.get("reason", "ping error")))
        else:
            out.append((PROBLEM, "the target did not answer even a tiny ICMP echo (%s): the probe cannot "
                        "measure the path; try a target that answers ping, or check the ICMP filter" %
                        result.get("reason", "no reply")))
        return out
    if result["first_fail"] is None:
        out.append((NOTE, "packets up to the largest size tried (%d bytes, MTU %d) all got through; "
                    "the path is not limiting" % (result["largest_ok"], path_mtu(result["largest_ok"]))))
        return out
    ok_mtu, fail = path_mtu(result["largest_ok"]), path_mtu(result["first_fail"])
    kind = result["fail_kind"]
    if kind == "icmp_too_big":
        if result["fail_mtu"]:
            out.append((PROBLEM, "a router on the path reported MTU %d (ICMP frag needed): the path "
                        "MTU is %d; this host should honour it" % (result["fail_mtu"], result["fail_mtu"])))
        else:
            out.append((PROBLEM, "a router on the path asked for smaller packets (ICMP frag needed "
                        "without a MTU): path MTU is about %d" % ok_mtu))
        out.append((NOTE, "the kernel keeps a learned path MTU per destination for about 10 minutes "
                    "by default, so later probes fail locally; this is expected"))
    elif kind == "local_too_big":
        limit = result["fail_mtu"] or ok_mtu
        if (local.get("underlay_mtu") and local["underlay_mtu"] > limit
                and limit not in local.get("interfaces", {}).values()):
            out.append((PROBLEM, "this host already limits packets to this target to MTU %d, below its "
                        "interface MTU %d: most likely a path MTU learned earlier (kept for about 10 "
                        "minutes by default), or an MTU set on the route. The path limit is still "
                        "there; it is not a new fault. Check with `ip route get <target>`"
                        % (limit, local["underlay_mtu"])))
        elif result["fail_mtu"]:
            out.append((PROBLEM, "this host's own interface limits packets to MTU %s (local error from "
                        "ping): the limit is local, not the path" % result["fail_mtu"]))
        elif local.get("underlay_mtu") and local["underlay_mtu"] < ok_mtu + 1:
            out.append((PROBLEM, "this host's default interface %s has MTU %d, which limits packets "
                        "before they are sent: the limit is local" % (local.get("default_route"),
                                                                      local["underlay_mtu"])))
        else:
            out.append((PROBLEM, "this host refused to send packets above MTU %d (kernel 'message too "
                        "long'): check interface MTU and routes" % ok_mtu))
    elif kind == "silent":
        out.append((PROBLEM, "BLACK HOLE: packets of MTU %d get through, but MTU %d vanish with no "
                    "ICMP reply. ICMP 'fragmentation needed' is probably blocked on the path or on "
                    "this host" % (ok_mtu, fail)))
    out.append((NOTE, "largest working packet: MTU %d (payload %d); first failing: MTU %d (payload %d)"
                % (ok_mtu, result["largest_ok"], fail, result["first_fail"])))
    return out


def recommendations(result, local):
    recs = []
    if not result.get("reachable") or result.get("first_fail") is None:
        return recs
    ok_mtu = path_mtu(result["largest_ok"])
    ifname = local.get("default_route") or "IFACE"
    recs.append("Lower this host's MTU for the path, only if it is the cause (not applied): "
                "`ip link set dev %s mtu %d`" % (ifname, ok_mtu))
    recs.append("For TCP through a VPN, tunnel or gateway, clamp the MSS to the path (not applied). "
                "MSS = path MTU - %d: `iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN "
                "-j TCPMSS --clamp-mss-to-pmtu`" % TCP_IP_HEADERS)
    if result.get("fail_kind") == "silent":
        recs.append("If you control the path, allow ICMP type 3 code 4 (fragmentation needed) both ways "
                    "so the sender learns the smaller size instead of losing packets")
    return recs


def parse_args(argv):
    ap = argparse.ArgumentParser(description="Find the largest packet that crosses a path and MTU mismatches. "
                                 "Read-only.")
    ap.add_argument("target", help="host name or IPv4 address that answers ping")
    ap.add_argument("--max-mtu", type=int, default=1500, help="largest MTU to test (default 1500)")
    ap.add_argument("--timeout", type=int, default=2, help="seconds to wait per probe (default 2)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of the report")
    ap.add_argument("--sys-net", default="/sys/class/net", help=argparse.SUPPRESS)
    ap.add_argument("--proc-route", default="/proc/net/route", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if not TARGET.match(args.target):
        ap.error("target must be a host name or IPv4 address")
    if not MIN_MTU <= args.max_mtu <= MAX_MTU:
        ap.error("--max-mtu must be between %d and %d" % (MIN_MTU, MAX_MTU))
    if not 1 <= args.timeout <= 30:
        ap.error("--timeout must be between 1 and 30 seconds")
    return args


def run(args, probe_fn=None):
    """Return the full result dict. probe_fn(size) -> (kind, mtu) can replace ping in tests."""
    max_payload = args.max_mtu - IP_ICMP_HEADERS
    if probe_fn is None:
        def probe_fn(size):
            return classify(*run_ping(args.target, size, args.timeout))
    result = search(probe_fn, max_payload)
    local = local_checks(args.sys_net, args.proc_route)
    findings = build_findings(result, local)
    return {"target": args.target, "tested_max_mtu": args.max_mtu, "path": result,
            "local": {k: v for k, v in local.items() if k != "findings"},
            "findings": [{"level": lvl, "text": t} for lvl, t in findings],
            "recommendations": recommendations(result, local)}


def print_report(res, out):
    p = res["path"]
    out.write("MTU probe to %s (tested up to MTU %d)\n\n" % (res["target"], res["tested_max_mtu"]))
    if p.get("reachable") and p.get("first_fail") is None:
        out.write("  Path MTU: at least %d (no limit found up to the tested maximum)\n"
                  % path_mtu(p["largest_ok"]))
    elif p.get("reachable"):
        out.write("  Largest working packet: MTU %d (payload %d)\n"
                  % (path_mtu(p["largest_ok"]), p["largest_ok"]))
        out.write("  First failing packet:   MTU %d (payload %d), answer: %s\n"
                  % (path_mtu(p["first_fail"]), p["first_fail"], p["fail_kind"]))
    out.write("\n  Local interfaces (default route %s, MTU %s):\n"
              % (res["local"]["default_route"] or "unknown", res["local"]["underlay_mtu"] or "unknown"))
    for name, mtu in res["local"]["interfaces"].items():
        out.write("    %-16s %d\n" % (name, mtu))
    out.write("\n  Findings:\n")
    if not res["findings"]:
        out.write("    none\n")
    for f in res["findings"]:
        out.write("    %s: %s\n" % (f["level"], f["text"]))
    if res["recommendations"]:
        out.write("\n  Suggested fixes (nothing was applied):\n")
        for r in res["recommendations"]:
            out.write("    - %s\n" % r)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        res = run(args)
    except FileNotFoundError:
        sys.stderr.write("mtu_probe: the ping command is not installed\n")
        return 3
    except subprocess.TimeoutExpired:
        sys.stderr.write("mtu_probe: ping did not return in time\n")
        return 3
    if not res["path"].get("reachable"):
        sys.stderr.write("mtu_probe: the probe could not measure the path (%s)\n"
                         % res["path"].get("reason", "no reply"))
        if args.json:
            json.dump(res, sys.stdout, indent=2)
            sys.stdout.write("\n")
        return 3
    if args.json:
        json.dump(res, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print_report(res, sys.stdout)
    return 1 if any(f["level"] == PROBLEM for f in res["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
