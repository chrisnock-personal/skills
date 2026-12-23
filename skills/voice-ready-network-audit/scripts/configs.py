"""Read SIP helper, UDP timeout, DSCP marking and voice VLAN settings from pasted configs.

Families (see the evidence page for which were tested and which are documentation-only):
- nftables: Linux netfilter, nft rules plus the conntrack sysctl (text samples in the tests, not run on a live host)
- ios: Cisco IOS-style command lines (documentation-only sample, no device used)
- routeros: MikroTik RouterOS-style command lines (documentation-only sample, no device used)

Comment lines are ignored. On IOS, "no ..." lines switch a feature off and are read as off.
A setting not found in the text is reported as "not in config", never as off or fine.
"""
import re

DSCP_VALUES = {"be": 0, "cs1": 8, "af11": 10, "af21": 18, "cs3": 24, "af31": 26,
               "af41": 34, "cs5": 40, "ef": 46, "cs6": 48}


def detect(text):
    if re.search(r"(?m)^\s*/ip firewall", text):
        return "routeros"
    if re.search(r"(?m)^\s*(table \S+ \S+|chain \S+ \{|flush ruleset)|nf_conntrack", text):
        return "nftables"
    if re.search(r"(?m)^\s*(ip inspect|interface \S+|switchport|service-policy|policy-map|ip nat)", text):
        return "ios"
    return None


def duration_s(text):
    """'30s', '3m', '1h', '1m30s', or a plain number of seconds."""
    if text.isdigit():
        return int(text)
    total, found = 0, False
    for num, unit in re.findall(r"(\d+)([hms])", text):
        found = True
        total += int(num) * {"h": 3600, "m": 60, "s": 1}[unit]
    return total if found else None


def dscp_of(token):
    token = token.lower()
    if token.isdigit():
        return int(token)
    return DSCP_VALUES.get(token)


def active_lines(text, family):
    """The text with comment lines removed; on IOS, the 'no' lines too (read separately)."""
    keep = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s[0] in "#!":
            continue
        if family == "ios" and s.startswith("no "):
            continue
        keep.append(line)
    return "\n".join(keep)


def _routeros_sip(text):
    """SIP helper in /ip firewall service-port, which may be one line or a section of lines."""
    in_section = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("/"):
            in_section = s.startswith("/ip firewall service-port")
            m = re.search(r"\bset sip disabled=(yes|no)\b", s) if in_section else None
        else:
            m = re.match(r"set sip disabled=(yes|no)\b", s) if in_section else None
        if m:
            return ("off" if m.group(1) == "yes" else "on"), m.group(0)
    return None, None


def _rules(family, raw):
    text = active_lines(raw, family)
    if family == "nftables":
        helper = re.search(r"ct helper (?:set )?\"?[\w-]*sip", text) or re.search(r"helper\s*=\s*\"?sip", text)
        off = re.search(r"nf_conntrack_helper\s*=\s*0", text)
        udp = re.search(r"nf_conntrack_udp_timeout\s*=\s*(\d+)", text)
        stream = re.search(r"nf_conntrack_udp_timeout_stream\s*=\s*(\d+)", text)
        # With both timeouts set, a phone and server that both send use the stream timeout.
        pick = stream or udp
        note = ("stream timeout used (traffic both ways); one-way timeout %s" % udp.group(1)
                if stream and udp else "")
        return {
            "sip_alg": ("on", helper.group(0)) if helper else (("off", off.group(0)) if off else (None, None)),
            "udp_timeout_s": (int(pick.group(1)), pick.group(0)) if pick else (None, None),
            "udp_note": note,
            "dscp": sorted({m.group(1).lower() for m in re.finditer(r"ip dscp set (\w+)", text)}),
            "vlan": sorted({m.group(1) for m in re.finditer(r"vlan id (\d+)", text)}),
        }
    if family == "ios":
        on = re.search(r"(?m)^\s*ip inspect name \S+ sip\b|\balg sip\b|^\s*ip nat service sip\b", text)
        off = re.search(r"(?m)^\s*no ip (?:inspect name \S+|nat service) sip\b", raw)
        idle = re.search(r"ip inspect udp idle-time (\S+)", text)
        nat = re.search(r"ip nat translation udp-timeout (\S+)", text)
        found = [(duration_s(m.group(1)), m.group(0)) for m in (idle, nat) if m]
        udp = min(found, key=lambda t: t[0] if t[0] is not None else 1e9) if found else (None, None)
        return {
            "sip_alg": ("on", on.group(0)) if on else (("off", off.group(0)) if off else (None, None)),
            "udp_timeout_s": udp,
            "udp_note": "",
            "dscp": sorted({m.group(1).lower() for m in re.finditer(r"(?:set (?:ip )?dscp|trust dscp)\s*(\w*)", text)} - {""})
                    + (["trust"] if re.search(r"trust dscp", text) else []),
            "vlan": sorted({m.group(1) for m in re.finditer(r"switchport voice vlan (\d+)", text)}),
        }
    if family == "routeros":
        alg = _routeros_sip(text)
        udp = re.search(r"udp-timeout=(\S+)", text)
        return {
            "sip_alg": alg,
            "udp_timeout_s": (duration_s(udp.group(1)), udp.group(0)) if udp else (None, None),
            "udp_note": "",
            "dscp": sorted({m.group(1) for m in re.finditer(r"new-dscp=(\w+)", text)}),
            "vlan": sorted({m.group(1) for m in re.finditer(r"vlan-id=(\d+)", text)}),
        }
    raise ValueError(family)


def read(text, family=None):
    """Return (family, settings dict). family None means it could not be recognised."""
    family = family or detect(text)
    if family is None:
        return None, None
    return family, _rules(family, text)
