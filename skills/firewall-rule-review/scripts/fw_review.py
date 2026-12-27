#!/usr/bin/env python3
"""Read-only review of exported firewall rules. Stdlib only.

Parses nftables (``nft list ruleset``), iptables-save, pf.conf and a generic
CSV, then reports, ranked by risk: allows from any to any, management / SIP /
database ports exposed to any source, broad allows, rules shadowed by an earlier
terminal rule, and user chains or sets nothing references. It never changes a
rule; every finding quotes the rule it is about.

Exit: 0 no findings, 1 findings, 2 usage or unreadable input.
"""
import argparse
import csv
import io
import ipaddress
import json
import re
import sys

MGMT = {22: "SSH", 23: "Telnet", 161: "SNMP", 830: "NETCONF", 3389: "RDP", 5900: "VNC",
        5985: "WinRM", 5986: "WinRM-TLS", 6443: "Kubernetes API"}
SIP = {5060: "SIP", 5061: "SIP-TLS", 5080: "SIP-alt", 5160: "SIP-alt"}
DATA = {3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch",
        11211: "memcached", 27017: "MongoDB"}
ALLOW = {"accept", "pass"}
TERMINAL = {"accept", "drop", "reject", "pass", "block"}
ANY4 = ipaddress.ip_network("0.0.0.0/0")
ANY6 = ipaddress.ip_network("::/0")
BUILTIN = {"INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING", "IN", "OUT"}
# Chains where traffic no rule matches reaches this host or is routed through it.
# OUTPUT (and NAT chains) with an ACCEPT policy are the normal default, not a hole.
POLICY_CHAINS = {"INPUT", "FORWARD"}
# Broadcast and multicast never reach a listening service from the internet.
NOT_UNICAST = [ipaddress.ip_network("255.255.255.255/32"), ipaddress.ip_network("224.0.0.0/4"),
               ipaddress.ip_network("ff00::/8")]
# A port range wider than this is reported once as a wide range, not as every
# well-known service that happens to fall inside it (RTP 10000-20000 is not memcached).
WIDE_RANGE = 1024


def port_range(text):
    """'22', '22-25', '22:25', 'http', '80,443', '{ 80, 443 }' -> sorted [(lo, hi)] or None for any."""
    text = (text or "").strip().strip("{}").strip().strip('"')
    if not text or text.lower() in ("any", "all"):
        return None
    named = {"ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "http": 80, "pop3": 110,
             "ntp": 123, "snmp": 161, "netconf-ssh": 830, "https": 443, "smb": 445, "mssql": 1433,
             "mysql": 3306, "rdp": 3389, "postgresql": 5432, "vnc": 5900, "winrm": 5985}
    out = []
    for part in re.split(r"[,\s]+", text):
        part = part.strip()
        if not part:
            continue
        m = re.fullmatch(r"(\d+)(?:[-:](\d+))?", part)
        if m:
            lo = int(m.group(1))
            out.append((lo, int(m.group(2) or lo)))
        elif part.lower() in named:
            out.append((named[part.lower()], named[part.lower()]))
        else:
            out.append((-1, -1))  # service name we don't know: keep it, never "any"
    return merge(out)


def merge(ranges):
    if not ranges:
        return None
    out = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def net(text):
    """'any', '' or an address -> a network (0.0.0.0/0 for any); None if unparsable."""
    text = (text or "").strip().strip('"')
    if text.lower() in ("", "any", "all", "0.0.0.0/0", "::/0"):
        return ipaddress.ip_network("0.0.0.0/0")
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def net_list(text):
    """A match's addresses -> a list of networks, [any] for any, None if unknown.

    A set such as { 192.0.2.1, 0.0.0.0/0 } keeps every address, not just the first,
    so an open member is still seen. A named set or macro is unknown, not any."""
    text = (text or "").strip().strip('"').strip()
    if text.lower() in ("", "any", "all"):
        return [ANY4, ANY6]
    out = []
    for part in re.split(r"[,\s]+", text.strip("{}")):
        if not part:
            continue
        n = net(part)
        if n is None:
            return None
        out.append(n)
    return out or [ANY4, ANY6]


def is_any(n):
    return n is not None and n.prefixlen == 0


def is_any_list(nets):
    return bool(nets) and any(n.prefixlen == 0 for n in nets)


def addrs_cover(a, b):
    """Every network in b is inside one in a. Unknown on either side proves nothing."""
    if a is None or b is None:
        return False
    return all(any(na.version == nb.version and na.supernet_of(nb) for na in a) for nb in b)


def covers(a, b):
    """Does rule a match everything rule b matches? Unknown or negated parts make it False."""
    if a.get("negated") or a.get("partial"):
        return False
    if a["proto"] and a["proto"] != "any" and a["proto"] != b["proto"]:
        return False
    if not addrs_cover(a["src"], b["src"]) or not addrs_cover(a["dst"], b["dst"]):
        return False
    if a["dport"] is not None:
        if b["dport"] is None:
            return False
        for lo, hi in b["dport"]:
            if not any(x <= lo and hi <= y for x, y in a["dport"]):
                return False
    if a["sport"] is not None:
        if b["sport"] is None:
            return False
        for lo, hi in b["sport"]:
            if not any(x <= lo and hi <= y for x, y in a["sport"]):
                return False
    if a.get("state") and a["state"] != b.get("state"):
        return False
    if a.get("iface") and a["iface"] != b.get("iface"):
        return False
    if a.get("dir") and a["dir"] != b.get("dir"):
        return False
    if a.get("dst_kind") and a["dst_kind"] != b.get("dst_kind"):
        return False  # a broadcast- or multicast-only rule covers no unicast traffic
    return True


def ports_hit(ranges, table, narrow_only=False):
    """The named ports in table that a rule's destination port set covers.

    With narrow_only, a range wider than WIDE_RANGE does not count: it is
    reported as a wide range instead."""
    if ranges is None:
        return dict(table)  # no port limit: every port
    out = {}
    for port, name in table.items():
        for lo, hi in ranges:
            if narrow_only and hi - lo + 1 > WIDE_RANGE:
                continue
            if lo <= port <= hi:
                out[port] = name
    return out


def is_established(state):
    """True only when every listed state is 'established' or 'related' (NEW keeps it open)."""
    if not state:
        return False
    names = {x.strip().lower() for x in state.split(",") if x.strip()}
    return bool(names) and names <= {"established", "related"}


def wide_ranges(ranges):
    return [(lo, hi) for lo, hi in (ranges or ()) if hi - lo + 1 > WIDE_RANGE]


def not_unicast(r):
    """True when the rule only matches broadcast or multicast destinations."""
    if r.get("dst_kind") in ("broadcast", "multicast"):
        return True
    dst = r["dst"]
    if not dst or is_any_list(dst):
        return False
    return all(any(n.version == b.version and n.subnet_of(b) for b in NOT_UNICAST) for n in dst)


# ---------- chain reachability ----------

def start_context(root=None):
    """No limit yet. root is the built-in chain the path starts in, when known."""
    return {"src": [ANY4, ANY6], "dst": [ANY4, ANY6], "sport": None, "dport": None, "proto": "any",
            "iface": None, "state": None, "dst_kind": None, "partial": False, "root": root}


def inter_nets(a, b):
    """The addresses both sides match; None for unknown, [] when they cannot both match."""
    if a is None or b is None:
        return None
    if is_any_list(a):
        return list(b)
    if is_any_list(b):
        return list(a)
    out = []
    for na in a:
        for nb in b:
            if na.version != nb.version:
                continue
            if na.subnet_of(nb):
                out.append(na)
            elif nb.subnet_of(na):
                out.append(nb)
    return out


def inter_ports(a, b):
    """(ports, unknown): the ports both sides match, None for any, [] for none."""
    if a is None:
        return b, False
    if b is None:
        return a, False
    if any(lo < 0 for lo, _ in a) or any(lo < 0 for lo, _ in b):
        return (b if any(lo < 0 for lo, _ in a) else a), True  # a service name we cannot read
    out = [(max(x, lo), min(y, hi)) for x, y in a for lo, hi in b if max(x, lo) <= min(y, hi)]
    return merge(out) or [], False


def combine(ctx, r):
    """The traffic that reaches rule r through a path with context ctx, or None if none can."""
    out = dict(ctx)
    # A negated match ("from ! 192.0.2.0/24") is kept as the wider side, so it is judged as
    # open rather than hidden as partly read; covers() still refuses to shadow with it.
    out["partial"] = ctx["partial"] or bool(r.get("partial"))
    for field in ("src", "dst"):
        both = inter_nets(ctx[field], r[field])
        if both is None:
            out["partial"] = True
            both = ctx[field] if r[field] is None else r[field]
        elif not both:
            return None
        out[field] = both
    for field in ("sport", "dport"):
        both, unknown = inter_ports(ctx[field], r[field])
        if both == []:
            return None
        out[field] = both
        out["partial"] = out["partial"] or unknown
    p1, p2 = ctx["proto"] or "any", r["proto"] or "any"
    if p1 != "any" and p2 != "any" and p1 != p2:
        return None
    out["proto"] = p2 if p1 == "any" else p1
    for field in ("iface", "state", "dst_kind"):
        out[field] = ctx[field] or r.get(field)
    return out


def chain_contexts(rules, roots, limit=64, hooks=None):
    """For each (table, chain), the contexts it is reached with from a root chain.

    A user chain inherits the matches of every rule that jumps to it, so a chain
    reached only from 'tcp dport 84' is judged as port 84, not as any-to-any.
    A chain no root reaches gets no context at all."""
    by_chain = {}
    for r in rules:
        by_chain.setdefault((r["table"], r["chain"]), []).append(r)
    contexts, seen = {}, {}
    queue = []
    for key in roots:
        contexts[key] = [start_context((hooks or {}).get(key, key[1]).upper())]
        seen[key] = {repr(sorted(contexts[key][0].items()))}
        queue.append((key, contexts[key][0]))
    while queue:
        key, ctx = queue.pop(0)
        for r in by_chain.get(key, ()):
            if not r.get("target") or r["action"] not in ("jump", "goto", r["target"].lower()):
                continue
            child = (r["table"], r["target"])
            if child not in by_chain and child not in contexts:
                continue  # a target such as LOG or MARK, not a chain
            nxt = combine(ctx, r)
            if nxt is None:
                continue
            mark = repr(sorted(nxt.items()))
            known = seen.setdefault(child, set())
            if mark in known:
                continue
            if len(known) >= limit:
                # Too many paths to follow: judge the chain on its own rules, which can
                # only report more, never less.
                nxt = start_context(ctx.get("root"))
                mark = repr(sorted(nxt.items()))
                if mark in known:
                    continue
            known.add(mark)
            contexts.setdefault(child, []).append(nxt)
            queue.append((child, nxt))
    return contexts


def new_rule(fmt, chain, action, raw, line, **kw):
    r = {"format": fmt, "table": "-", "chain": chain, "action": action, "raw": raw.strip(), "line": line,
         "proto": "any", "src": [ANY4, ANY6], "dst": [ANY4, ANY6],
         "sport": None, "dport": None, "iface": None, "state": None, "target": None,
         "negated": False, "partial": False, "quick": False, "dir": None}
    r.update(kw)
    return r


# ---------- parsers ----------

# Expressions the nftables reader fully accounts for. Whatever is left on a line
# after these (and the action) is an unmodelled match, so the rule is only partly read.
NFT_PLAIN = [
    # First: its words include icmp and tcp, which the rules below would take on their own.
    r"\breject(?:\s+with\s+(?:icmpx?|icmpv6|tcp)\s+(?:type\s+)?[\w-]+|\s+with\s+tcp\s+reset)?",
    r"\b(?:ip|ip6)\s+(?:saddr|daddr)\s+(?:!=)?\s*(?:\{[^}]*\}|\S+)",
    r"\b(?:tcp|udp|th|sctp)\s+(?:dport|sport)\s+(?:!=)?\s*(?:\{[^}]*\}|\S+)",
    r"\b(?:dport|sport)\s+(?:!=)?\s*(?:\{[^}]*\}|\S+)",
    r"\bct\s+state\s+(?:!=)?\s*(?:\{[^}]*\}|\S+)",
    r"\b(?:iif|oif)(?:name)?\s+(?:!=)?\s*(?:\{[^}]*\}|\"[^\"]*\"|[\w.*-]+)",
    r"\b(?:meta\s+)?l4proto\s+\S+",
    r"\b(?:ip|ip6)\s+protocol\s+\S+",
    r"\b(?:tcp|udp|sctp|icmpv6|icmp)\b",
    r"\bcounter(?:\s+packets\s+\d+\s+bytes\s+\d+)?",
    r"\bcomment\s+(?:\"[^\"]*\"|\S+)",
    r"\blog(?:\s+(?:prefix|level|flags|group|snaplen|queue-threshold)\s+(?:\"[^\"]*\"|\S+))*",
    r"\b(?:accept|drop|continue|return)\b",
    r"\b(?:jump|goto)\s+\S+",
    r"\b(?:meta\s+)?pkttype\s+(?:broadcast|multicast)\b",
    r"\bfib\s+daddr\s+type\s+(?:broadcast|multicast)\b",
]


def parse_nftables(text):
    rules, sets, policies, chain, table = [], {}, {}, None, "-"
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip().rstrip(";")
        if not line:
            continue
        if chain is None:
            m = re.match(r"(?:add\s+)?table\s+(\S+)\s+(\S+)", line)
            if m:
                table = "%s %s" % (m.group(1), m.group(2))
                continue
            m = re.match(r"(?:add\s+)?set\s+(\S+)", line)
            if m:
                sets[m.group(1)] = no
                continue
            m = re.match(r"(?:add\s+)?chain\s+(\S+)\s*\{?", line)
            if m:
                chain = m.group(1)
                continue
        if line.startswith("}"):
            chain = None
            continue
        if chain is None:
            continue
        m = re.match(r"type\s+(\w+)\s+hook\s+(\w+)", line)
        if m:
            p = re.search(r"\bpolicy\s+(\w+)", line)
            # Only a filter chain on the input or forward hook lets unmatched traffic in.
            if p and m.group(1) == "filter" and m.group(2).upper() in POLICY_CHAINS:
                policies[(table, chain)] = p.group(1)
            continue
        # Text inside a comment or a log prefix is not a match: never let it
        # change src/dst/ports. The original line is still quoted in findings.
        scan = re.sub(r'\bcomment\s+(?:"[^"]*"|\S+)', 'comment', line)
        scan = re.sub(r'\blog\b(?:\s+(?:prefix|level|flags|group|snaplen|queue-threshold)'
                      r'\s+(?:"[^"]*"|\S+))*', 'log', scan)
        action = "continue"
        for word in ("accept", "drop", "reject"):
            if re.search(r"(?:^|\s)%s(?:\s|$)" % word, scan):
                action = word
        m = re.search(r"\breject\s+with\s+((?:icmpx?|icmpv6|tcp)\s+(?:type\s+)?[\w-]+|tcp\s+reset)", scan)
        reject_with = m.group(1) if m else None  # the reject type is kept in the rule, and in the raw line
        m = re.search(r"(?:^|\s)(jump|goto)\s+(\S+)", scan)
        target = m.group(2) if m else None
        if m:
            action = m.group(1)
        kw = {"target": target, "table": table}
        if reject_with and action == "reject":
            kw["reject_with"] = reject_with
        for field in ("saddr", "daddr"):
            found = []
            for m in re.finditer(r"\b(?:ip|ip6)\s+%s\s+(!=)?\s*(\{[^}]*\}|\S+)" % field, scan):
                if m.group(1):
                    kw["negated"] = True
                    found = [ANY4, ANY6]
                    break
                part = net_list(m.group(2))
                if part is None:
                    kw["partial"] = True
                    found = None
                    break
                found.extend(part)
            if found:
                kw["src" if field == "saddr" else "dst"] = found
        for key, field in (("dport", "dport"), ("sport", "sport")):
            m = re.search(r"\b(?:tcp|udp|th|sctp)\s+%s\s+(!=)?\s*(\{[^}]*\}|\S+)" % key, scan)
            if not m:
                m = re.search(r"\b%s\s+(!=)?\s*(\{[^}]*\}|\S+)" % key, scan)
            if m:
                if m.group(1):
                    kw["negated"] = True
                else:
                    kw[field] = port_range(m.group(2))
        m = re.search(r"\b(?:meta\s+)?l4proto\s+(\w+)", scan)
        if m:
            kw["proto"] = m.group(1)
        m = re.search(r"\b(?:ip|ip6)\s+protocol\s+(\w+)", scan)
        if m:
            kw["proto"] = m.group(1)
        for p in ("tcp", "udp", "icmp", "icmpv6", "sctp"):
            if re.search(r"(?:^|\s)%s(?:\s|$)" % p, scan) and kw.get("proto", "any") == "any":
                kw["proto"] = p
        m = re.search(r"\b(?:iif|oif)(?:name)?\s+(!=)?\s*(\{[^}]*\}|\"[^\"]*\"|[\w.*-]+)", scan)
        if m:
            value = m.group(2)
            if m.group(1):
                kw["negated"] = True
            elif value.startswith("{"):
                kw["partial"] = True  # an interface set: we do not model membership
            else:
                kw["iface"] = value.strip('"')
        m = re.search(r"\bct\s+state\s+(!=)?\s*(\{[^}]*\}|\S+)", scan)
        if m:
            if m.group(1):
                kw["negated"] = True
            else:
                kw["state"] = "".join(m.group(2).strip("{}").split())
        m = re.search(r"\b(?:pkttype|fib\s+daddr\s+type)\s+(broadcast|multicast)\b", scan)
        if m:
            kw["dst_kind"] = m.group(1)
        if re.search(r"\blimit\b", scan):
            # A rate limit still leaves the port open to everyone, but the exact
            # match is not modelled, so the rule must never shadow another one.
            kw["open_anyway"] = True
        rest = line
        for pattern in NFT_PLAIN:
            rest = re.sub(pattern, " ", rest)
        rest = re.sub(r"[,;{}()]", " ", rest)
        if rest.split():
            kw["partial"] = True
        r = new_rule("nftables", chain, action, raw, no, **kw)
        if r["src"] is None or r["dst"] is None:
            r["partial"] = True
        rules.append(r)
    return rules, sets, policies


def nft_base_chains(text):
    """{(table, chain): hook} for every nftables chain attached to a hook: where packets enter."""
    out, chain, table = {}, None, "-"
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().rstrip(";")
        if chain is None:
            m = re.match(r"(?:add\s+)?table\s+(\S+)\s+(\S+)", line)
            if m:
                table = "%s %s" % (m.group(1), m.group(2))
                continue
            m = re.match(r"(?:add\s+)?chain\s+(\S+)\s*\{?", line)
            if m and not line.startswith("set"):
                chain = m.group(1)
                continue
        if line.startswith("}"):
            chain = None
        elif chain and re.match(r"type\s+\w+\s+hook", line):
            out[(table, chain)] = re.match(r"type\s+\w+\s+hook\s+(\w+)", line).group(1)
    return out


IPT_FLAG = {"-p": "proto", "--protocol": "proto", "-s": "src", "--source": "src", "-d": "dst",
            "--destination": "dst", "--dport": "dport", "--dports": "dport", "--destination-port": "dport",
            "--sport": "sport", "--sports": "sport", "--source-port": "sport", "-i": "iface",
            "--in-interface": "iface", "-o": "iface", "--out-interface": "iface", "--state": "state", "--ctstate": "state", "-j": "target",
            "-g": "target", "--goto": "target"}  # -g is a goto: its chain is read like a jump (#36)
IPT_MODULES = {"tcp", "udp", "multiport", "conntrack", "state", "icmp", "icmp6", "comment", "limit",
               "pkttype", "addrtype"}
IPT_HARMLESS = {"--comment"}


def parse_iptables(text):
    rules, chains, policy, table = [], [], {}, "-"
    blocks = {}
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        # iptables-save -c prints a [packets:bytes] counter before the rule.
        line = re.sub(r"^\[\d+:\d+\]\s*", "", line)
        if line.startswith("*"):
            # iptables-save and ip6tables-save pasted into one file both have *filter:
            # a second block of the same table is a separate firewall, never merged.
            name = line[1:].strip()
            blocks[name] = blocks.get(name, 0) + 1
            table = name if blocks[name] == 1 else "%s (block %d)" % (name, blocks[name])
            continue
        if line.startswith(":"):
            parts = line[1:].split()
            if parts:
                chains.append((table, parts[0]))
                policy[(table, parts[0])] = parts[1] if len(parts) > 1 else "-"
            continue
        if not line.startswith("-A "):
            continue
        # A comment is free text, not a match: "--comment \"ssh from -s 10.0.0.1\"".
        words = re.sub(r'--comment\s+(?:"[^"]*"|\S+)', '', line).split()
        chain = words[1]
        kw, i, negated = {"table": table}, 2, False
        while i < len(words):
            w = words[i]
            if w == "!":
                negated = True
                i += 1
                continue
            if w == "-m" and i + 1 < len(words):
                if words[i + 1] not in IPT_MODULES:
                    kw["partial"] = True
                i += 2
                continue
            if w in ("--pkt-type", "--dst-type") and i + 1 < len(words):
                kind = words[i + 1].lower()
                if not negated and kind in ("broadcast", "multicast"):
                    kw["dst_kind"] = kind
                elif not (w == "--dst-type" and kind == "local" and not negated):
                    kw["partial"] = True  # LOCAL is "to this host": it narrows nothing
                negated = False
                i += 2
                continue
            if w == "--reject-with" and i + 1 < len(words):
                kw["reject_with"] = words[i + 1]  # a reject type: the target is still REJECT
                i += 2
                continue
            if w in ("--limit", "--limit-burst") and i + 1 < len(words):
                kw["open_anyway"] = True
                i += 2
                continue
            field = IPT_FLAG.get(w)
            if field and i + 1 < len(words):
                val = words[i + 1]
                if negated:
                    # "! -s X" leaves the field as any: wider than the truth, so the rule is
                    # judged as open (never hidden), and covers() refuses to shadow with it.
                    kw["negated"] = True
                    kw.setdefault("excepts", []).append("%s %s" % (NEG_NAME.get(field, w), val))
                elif field == "proto" and val.lower() == "all":
                    kw[field] = "any"
                elif field in ("src", "dst"):
                    kw[field] = net_list(val)
                elif field in ("dport", "sport"):
                    kw[field] = port_range(val)
                elif field == "target":
                    kw["target"] = val
                    kw["action"] = val.lower()
                else:
                    kw[field] = val
                i += 2
                negated = False
            else:
                if w.startswith("--") and w not in IPT_HARMLESS:
                    kw["partial"] = True
                i += 1
        kw.setdefault("action", "continue")
        rules.append(new_rule("iptables", chain, kw.pop("action"), raw, no, **kw))
    return rules, {"chains": chains, "policies": policy}


PF_ACTION = {"pass": "accept", "block": "drop", "match": "continue"}
PF_PARTIAL = {"tos", "tag", "user", "group", "max", "modulate", "scrub", "rdr-to",
              "nat-to", "divert-to", "reply-to", "probability"}


def pf_value(words, i):
    """A pf value: one word, or a { a, b } group joined into one string."""
    if i >= len(words):
        return "", i
    if words[i] == "{":
        parts, j = [], i + 1
        while j < len(words) and words[j] != "}":
            parts.append(words[j].strip(","))
            j += 1
        return " ".join(parts), j + 1
    return words[i], i + 1


def parse_pf(text):
    rules, macros, tables, anchors = [], {}, {}, []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"(\w+)\s*=\s*(.+)$", line)
        if m and not line.startswith(("pass", "block", "match", "anchor", "table")):
            macros[m.group(1)] = m.group(2).strip().strip('"')
            continue
        m = re.match(r"table\s+<([\w-]+)>\s*\{([^}]*)\}", line)
        if m:
            tables[m.group(1)] = no
            continue
        m = re.match(r"anchor\s+\"?([\w./-]+)\"?", line)
        if m:
            anchors.append(m.group(1))
            continue
        words = re.sub(r'\blabel\s+(?:"[^"]*"|\S+)', '', line).split()
        if words[0] not in PF_ACTION:
            continue
        action = PF_ACTION[words[0]]
        kw, i, negated = {"table": "pf"}, 1, False
        if "quick" in words:
            kw["quick"] = True
        if any(w in PF_PARTIAL for w in words):
            kw["partial"] = True
        while i < len(words):
            w = words[i]
            if w == "!":
                negated = True
                i += 1
                continue
            if w in ("in", "out"):
                kw["dir"] = w
                i += 1
            elif w == "on" and i + 1 < len(words):
                kw["iface"] = words[i + 1]
                i += 2
            elif w == "proto" and i + 1 < len(words):
                val, i = pf_value(words, i + 1)
                if negated:
                    kw["negated"] = True
                else:
                    kw["proto"] = val
                    if " " in val:
                        members = {x.strip().lower() for x in val.split()}
                        if members <= {"tcp", "udp", "sctp"}:
                            kw["proto"] = "any"  # all of these have ports
                        else:
                            kw["partial"] = True  # a mixed protocol set is not modelled
            elif w in ("from", "to") and i + 1 < len(words):
                i += 1
                while i < len(words) and words[i].startswith("("):
                    i += 1  # an interface in parentheses: to (em0) port 22
                if i < len(words) and words[i] == "port" and i + 1 < len(words):
                    val, i = pf_value(words, i + 1)
                    val = " ".join(macros.get(x, x) for x in val.split())
                    if negated:
                        kw["negated"] = True
                    else:
                        kw["sport" if w == "from" else "dport"] = port_range(val)
                else:
                    val, i = pf_value(words, i)
                    if val.startswith("!"):
                        negated, val = True, val[1:]
                    val = " ".join(macros.get(x, x) for x in val.split())
                    if negated:
                        kw["negated"] = True
                    else:
                        kw["src" if w == "from" else "dst"] = net_list(val)
            elif w == "port" and i + 1 < len(words):
                val, i = pf_value(words, i + 1)
                val = " ".join(macros.get(x, x) for x in val.split())
                if negated:
                    kw["negated"] = True
                else:
                    kw["dport"] = port_range(val)
            else:
                i += 1
            negated = False
        rules.append(new_rule("pf", kw.pop("dir", "in"), action, raw, no, **kw))
    return rules, {"tables": tables, "anchors": anchors}


CSV_ALIASES = {"action": "action", "proto": "proto", "protocol": "proto", "src": "src", "source": "src",
               "dst": "dst", "destination": "dst", "sport": "sport", "dport": "dport",
               "port": "dport", "chain": "chain", "comment": "comment", "name": "name"}


CSV_ANY = {"*", "0.0.0.0", "::", "any", "all", ""}


def csv_addrs(value):
    """A CSV address cell -> (networks, readable). An unreadable cell is treated as any, never as nothing."""
    if (value or "").strip().lower() in CSV_ANY:
        return [ANY4, ANY6], True
    nets = net_list(value)
    if nets is None:
        return [ANY4, ANY6], False
    return nets, True


def parse_csv(text):
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    names = {(k or "").strip().lower() for k in (reader.fieldnames or [])}
    if "action" not in names:
        # Not a CSV rule list (iptables -S, ufw, plain text). Reporting "0 findings" for it
        # would look like a reviewed, clean ruleset, so refuse it by name (#31).
        raise ValueError("unrecognised format: expected a CSV with an action column "
                         "(nftables, iptables-save and pf exports are detected automatically)")
    rows = list(reader)
    rules = []
    for no, row in enumerate(rows, 2):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        m = {CSV_ALIASES[k]: v for k, v in row.items() if k in CSV_ALIASES}
        src, src_ok = csv_addrs(m.get("src"))
        dst, dst_ok = csv_addrs(m.get("dst"))
        action = m.get("action", "").lower() or "continue"
        target = m.get("action") if action not in ("accept", "allow", "drop", "deny", "reject") else None
        if action in ("allow", "permit"):
            action = "accept"
        if action in ("deny", "block"):
            action = "drop"
        rules.append(new_rule("csv", m.get("chain", "-"), action, ",".join(row.values()), no,
                              proto=m.get("proto") or "any", src=src, dst=dst,
                              sport=port_range(m.get("sport")), dport=port_range(m.get("dport")),
                              target=target, partial=not (src_ok and dst_ok)))
    return rules


def find_format(text):
    head = text.lstrip()
    if head.startswith("*") or re.search(r"^:\w+ \w+", text, re.M):
        return "iptables"
    if re.search(r"^\s*(?:pass|block|match|anchor)\s|^set skip", text, re.M):
        return "pf"
    if re.search(r"^\s*(?:table|chain)\s+\S+|hook\s+(?:input|output|forward)\b", text, re.M):
        return "nftables"
    return "csv"


# ---------- review ----------

OUTBOUND = {"OUTPUT", "POSTROUTING"}
NEG_NAME = {"src": "source", "dst": "destination", "dport": "port", "sport": "source port",
            "proto": "protocol", "iface": "interface"}


def port_text(ranges):
    return ", ".join(str(lo) if lo == hi else "%d-%d" % (lo, hi) for lo, hi in ranges)


def exposure(r, eff):
    """Exposure findings for rule r, judged on the traffic eff that can reach it."""
    out = []
    if r["action"] not in ALLOW:
        return out
    # Established/related traffic is not an exposure: the flow already exists.
    if is_established(eff.get("state")):
        return out
    # Port findings only make sense for a transport protocol that has ports.
    if eff["proto"] not in ("any", "tcp", "udp", "sctp"):
        return out
    if not_unicast(dict(eff, dst_kind=eff.get("dst_kind") or r.get("dst_kind"))):
        return out  # broadcast or multicast only: no listening service is exposed
    outbound = eff.get("root") in OUTBOUND or (r["format"] == "pf" and r["chain"] == "out")
    # A loopback-only allow is not exposed to the network.
    anywhere = is_any_list(eff["src"]) and eff["iface"] not in ("lo", "lo0")
    dport = eff["dport"]
    if anywhere and dport is not None and any(lo < 0 for lo, _ in dport):
        out.append(("medium", "Allow on a service name this review does not know: check by hand: %s"
                    % r["raw"]))
    if not eff["partial"] or r.get("open_anyway"):
        if anywhere and dport is None:
            if is_any_list(eff["dst"]):
                out.append(("high", "Allow from any to any, with no port limit"))
            else:
                out.append(("high", "Allow from any source with no port limit"))
        elif anywhere:
            for table, label in ((MGMT, "management"), (SIP, "telephony"), (DATA, "database")):
                hit = ports_hit(dport, table, narrow_only=True)
                if hit:
                    out.append(("high", "%s port%s exposed to any source: %s" % (
                        label.capitalize(), "s" if len(hit) > 1 else "",
                        ", ".join("%d (%s)" % (p, n) for p, n in sorted(hit.items())))))
            for lo, hi in wide_ranges(dport):
                inside = {}
                for table in (MGMT, SIP, DATA):
                    inside.update(ports_hit([(lo, hi)], table))
                out.append(("medium", "Wide port range %d-%d (%d ports) open to any source%s: check it is "
                            "intended (on a phone system this is usually RTP media)" % (
                                lo, hi, hi - lo + 1, "; it includes " + ", ".join(
                                    "%d (%s)" % (p, n) for p, n in sorted(inside.items())) if inside else "")))
            named = set()
            for table in (MGMT, SIP, DATA):
                named.update(ports_hit(dport, table, narrow_only=True))
            others = [(lo, hi) for lo, hi in dport if lo >= 0 and hi - lo + 1 <= WIDE_RANGE
                      and not (lo == hi and lo in named)]
            if others and not outbound:  # a port this host sends to is not open on it
                # Every port open to any source is reported, named or not, whatever the destination.
                out.append(("medium", "Allow from any source%s on a port set: %s" % (
                    " to any destination" if is_any_list(eff["dst"]) else "", port_text(others))))
        elif is_any_list(eff["dst"]) and dport is None and eff["iface"] is None:
            if eff.get("root") == "INPUT":
                # Traffic to this host from a limited source: a trusted-network rule, not egress.
                out.append(("medium", "Allow with no port limit from a limited source: check every "
                            "address in it is trusted"))
            else:
                out.append(("medium", "Allow to any destination with no port limit"))
    elif anywhere and dport is not None and any(lo < 0 for lo, _ in dport):
        pass  # reported above
    elif anywhere and dport is not None and any(
            ports_hit(dport, t, narrow_only=True) for t in (MGMT, SIP, DATA)):
        # A partly read allow is never trusted as "safe", but it is not hidden either.
        out.append(("medium", "Partly read allow: check by hand whether it exposes a listed "
                    "port: %s" % r["raw"]))
    if out and r.get("excepts"):
        out = [(sev, "%s (all except %s)" % (what, ", ".join(r["excepts"]))) for sev, what in out]
    return out


RANK = {"high": 0, "medium": 1, "low": 2}


def where(table):
    """Name the block when a table appears twice (iptables-save then ip6tables-save)."""
    return " (in %s)" % table if " (block " in table else ""


def review(rules, structures=None):
    """Findings as (severity, what, rule). One finding per rule: several problems
    with the same rule are joined, at the highest severity, so the count is rules."""
    structures = structures or {}
    roots = structures.get("roots")
    contexts = chain_contexts(rules, roots, hooks=structures.get("hooks")) if roots is not None else None
    per_rule, order, seen = {}, [], []
    unreachable = set()

    def add(r, sev, what):
        key = id(r)
        if key not in per_rule:
            per_rule[key] = [sev, [], r]
            order.append(key)
        entry = per_rule[key]
        if what not in entry[1]:
            entry[1].append(what)
        if RANK[sev] < RANK[entry[0]]:
            entry[0] = sev

    for r in rules:
        chain = (r["table"], r["chain"])
        if r["src"] is None or r["dst"] is None:
            r["partial"] = True  # an address we could not read: never judged as "safe"
        if contexts is None:
            paths = [start_context()]
        else:
            paths = contexts.get(chain, [])
            if not paths:
                unreachable.add(chain)
        shadowed = False
        for earlier in seen:
            if (earlier["table"], earlier["chain"]) != chain or earlier["action"] not in TERMINAL:
                continue
            # pf is last-match-wins: an earlier rule only shadows when it is 'quick'.
            if earlier["format"] == "pf" and not earlier.get("quick"):
                continue
            if earlier.get("state") is not None:
                continue
            if earlier.get("open_anyway"):
                continue  # a rate-limited rule still lets traffic in, but must not shadow
            if covers(earlier, r):
                add(r, "low", "Shadowed by the earlier %s rule on line %d: this rule can never match"
                    % (earlier["action"], earlier["line"]))
                shadowed = True
                break
        if not shadowed:
            # A rule that can never match exposes nothing: only the shadow is reported.
            for ctx in paths:
                eff = combine(ctx, r)
                if eff is None:
                    continue
                for sev, what in exposure(r, eff):
                    add(r, sev, what)
        if r["action"] in TERMINAL:
            seen.append(r)
    findings = [(sev, "; ".join(whats), r) for sev, whats, r in (per_rule[k] for k in order)]
    used_chains = {(r["table"], r["target"]) for r in rules if r["target"]}
    for key in sorted(structures.get("chains", ())):
        table, chain = key
        if key not in used_chains and chain.upper() not in BUILTIN:
            findings.append(("low", "Chain %s%s is never referenced" % (chain, where(table)), None))
    for table, chain in sorted(unreachable):
        if (table, chain) in used_chains:
            findings.append(("low", "Chain %s%s is only reached from chains that are never used, so its "
                             "rules were not judged for exposure: review them if something jumps there"
                             % (chain, where(table)), None))
    for name in sorted(structures.get("sets", {})):
        if not any(name in r["raw"] for r in rules):
            findings.append(("low", "Set %s is never used by a rule" % name, None))
    for (table, chain), policy in sorted(structures.get("policies", {}).items()):
        if table.split(" (")[0] not in ("filter", "-") and structures.get("format") == "iptables":
            continue  # nat, mangle and raw policies do not decide what is let in
        if policy.lower() == "accept" and chain.upper() in POLICY_CHAINS:
            findings.append(("medium", "Built-in chain %s%s has an ACCEPT policy: traffic no rule matches is "
                             "allowed" % (chain, where(table)), None))
    findings.sort(key=lambda f: (RANK[f[0]], f[1]))
    return findings


def main(argv=None):
    p = argparse.ArgumentParser(description="Review exported firewall rules, read-only.")
    p.add_argument("file", nargs="?", default="-", help="export file, or - for stdin")
    p.add_argument("--format", choices=["auto", "nftables", "iptables", "pf", "csv"], default="auto")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    a = p.parse_args(argv)
    try:
        text = sys.stdin.read() if a.file == "-" else open(a.file, encoding="utf-8-sig", errors="replace").read()
    except OSError as e:
        print("error: cannot read %s: %s" % (a.file, e), file=sys.stderr)
        return 2
    fmt = find_format(text) if a.format == "auto" else a.format
    try:
        return _review_text(text, fmt, a)
    except (ValueError, csv.Error, RecursionError, MemoryError) as e:
        print("error: %s" % (e or "input could not be read"), file=sys.stderr)
        return 2


def _review_text(text, fmt, a):
    structures = {}
    if fmt == "nftables":
        rules, sets, policies = parse_nftables(text)
        structures["sets"] = sets
        structures["policies"] = policies
        bases = nft_base_chains(text)
        structures["hooks"] = bases
        # Without a base chain in the export (a pasted fragment), every chain is an entry.
        structures["roots"] = bases or sorted({(r["table"], r["chain"]) for r in rules})
    elif fmt == "iptables":
        rules, parsed = parse_iptables(text)
        structures["chains"] = parsed["chains"]
        structures["policies"] = parsed["policies"]
        structures["format"] = "iptables"
        declared = {(t, c) for t, c in parsed["chains"]} | {(r["table"], r["chain"]) for r in rules}
        roots = sorted(k for k in declared if k[1].upper() in BUILTIN)
        structures["roots"] = roots or sorted(declared)
    elif fmt == "pf":
        rules, structures = parse_pf(text)
        structures["chains"] = []  # pf anchors are not chains: nothing to report as unreferenced
        structures["sets"] = structures.pop("tables", {})
    else:
        rules = parse_csv(text)
    findings = review(rules, structures)
    if not rules and not findings and not any(structures.get(k) for k in ("policies", "chains", "roots")):
        print("error: no rules could be read from the input (empty or unrecognised format)", file=sys.stderr)
        return 2
    partial = sum(1 for r in rules if r.get("partial"))
    if a.json:
        print(json.dumps({"format": fmt, "rules": len(rules), "partialRules": partial, "findings": [
            {"severity": s, "what": w, "rule": r and r["raw"], "line": r and r["line"]} for s, w, r in findings]},
            indent=2))
    else:
        print("%s: %d rules, %d findings" % (fmt, len(rules), len(findings)))
        for sev, what, r in findings:
            print("[%s] %s" % (sev.upper(), what))
            if r:
                print("    line %d: %s" % (r["line"], r["raw"]))
        if partial:
            print("note: %d rule(s) were only partly read (an unknown match such as a limit, a set or a "
                  "negation); they are never used to shadow other rules" % partial)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
