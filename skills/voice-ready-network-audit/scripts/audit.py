#!/usr/bin/env python3
"""Voice-ready network audit: captures and router/firewall configs, read-only and offline.

Exit codes: 0 all checked things are fine, 1 something needs work, 3 something could not
be checked (and nothing needs work), 2 wrong use. A result is never "fine" unless it was seen.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import capture  # noqa: E402
import configs  # noqa: E402
import rtp_quality  # noqa: E402
import sip_alg  # noqa: E402

FINE, NEEDS, NOT = "fine", "needs work", "could not be checked"
AUDIO_OK = {46}
SIGNALLING_OK = {24, 26}


class Report:
    def __init__(self):
        self.items = []

    def add(self, area, verdict, detail, fix=""):
        self.items.append({"area": area, "verdict": verdict, "detail": detail, "fix": fix})

    def exit_code(self):
        verdicts = {i["verdict"] for i in self.items}
        if NEEDS in verdicts:
            return 1
        if NOT in verdicts or not self.items:
            return 3
        return 0


def check_dscp(rep, label, s):
    for kind, expected, fix in (
            ("audio", AUDIO_OK, "Mark RTP audio as EF (DSCP 46) at the phone or softphone, and keep "
                                "the marking on every switch and router hop that trusts it."),
            ("signalling", SIGNALLING_OK, "Mark SIP as CS3 or AF31 at the phone and keep it on the "
                                          "trunk and router hops.")):
        seen = s[kind]
        area = "%s marking, %s" % (kind.capitalize(), label)
        if not seen:
            rep.add(area, NOT, "no %s packets found in this capture" % kind)
            continue
        for direction, counts in sorted(seen.items()):
            total = sum(counts.values())
            good = sum(n for v, n in counts.items() if v in expected)
            name = "%s (%s)" % (direction, capture.dscp_name(max(counts, key=counts.get)))
            if good == total:
                rep.add(area, FINE, "%s: all %d packets marked as expected" % (name, total))
            else:
                other = ", ".join(capture.dscp_name(v) for v in sorted(counts) if v not in expected)
                rep.add(area, NEEDS, "%s: %d of %d packets not marked as expected (%s)" % (
                    name, total - good, total, other), fix)


def check_streams(rep, label, s, clock, voice_vlan):
    streams = []
    for ssrc, pkts in s["rtp"].items():
        pkts.sort(key=lambda e: e["t"])
        res = rtp_quality.analyse(pkts, clock)
        res["ssrc"] = "0x%08X" % ssrc
        res["direction"] = pkts[0]["direction"]
        streams.append(res)
    area = "Loss and jitter, %s" % label
    checked = [r for r in streams if r["verdict"] != "not checked"]
    if not checked:
        why = streams[0]["detail"] if streams else "no RTP streams found (heuristic detection)"
        rep.add(area, NOT, why)
    else:
        bad = [r for r in checked if r["verdict"] == NEEDS]
        worst_loss = max(r["loss_pct"] for r in checked)
        worst_jit = max(r["jitter_ms"] for r in checked)
        if bad:
            detail = "; ".join("%s %s: %s" % (r["direction"], r["ssrc"], r["detail"]) for r in bad[:3])
            rep.add(area, NEEDS, detail,
                    "Fix the link or queue carrying the audio first: check the switch port speed and "
                    "duplex, WAN load and QoS queues. Re-capture after the change.")
        else:
            rep.add(area, FINE, "%d stream(s), worst loss %.2f%%, worst jitter %.1f ms" % (
                len(checked), worst_loss, worst_jit))
    if len(checked) < len(streams):
        rep.add("Short streams, %s" % label, NOT,
                "%d stream(s) had fewer than %d packets and were not judged" % (
                    len(streams) - len(checked), rtp_quality.MIN_PACKETS))
    if voice_vlan is not None:
        vlans = {e["vlan"] for pkts in s["rtp"].values() for e in pkts if e["vlan"] is not None}
        # Untagged audio next to tagged audio is not "all on the voice VLAN": count it and say so (#34).
        untagged = sum(1 for pkts in s["rtp"].values() for e in pkts if e["vlan"] is None)
        area = "Voice VLAN, %s" % label
        if not vlans:
            rep.add(area, NOT, "no VLAN tags on audio; the capture was taken untagged")
        elif (vlans - {voice_vlan}) or untagged:
            parts = []
            if vlans - {voice_vlan}:
                parts.append("audio seen on VLAN(s) %s" % ", ".join(str(v) for v in sorted(vlans - {voice_vlan})))
            if untagged:
                parts.append("%d audio packet(s) carry no VLAN tag" % untagged)
            rep.add(area, NEEDS, "%s; voice VLAN is %d" % ("; ".join(parts), voice_vlan),
                    "Put phone audio on the voice VLAN and tag it on the phone port and trunk.")
        else:
            rep.add(area, FINE, "all audio on VLAN %d" % voice_vlan)
    return streams


def check_marking_between(rep, near, far):
    """Compare the same stream in both captures: where does marking disappear?"""
    if not (near and far):
        return
    area = "Marking kept between near and far"
    common = [k for k in near["rtp"] if k in far["rtp"]]
    lost, kept, nothing = [], 0, 0
    for ssrc in common:
        n = _ef_share(near["rtp"][ssrc])
        f = _ef_share(far["rtp"][ssrc])
        if n < 0.5:
            nothing += 1                   # no EF at near: nothing to compare
        elif f < n - 0.05:
            lost.append("0x%08X: EF %d%% at near, %d%% at far" % (ssrc, round(n * 100), round(f * 100)))
        else:
            kept += 1
    if not common:
        rep.add(area, NOT, "no RTP stream (same SSRC) appears in both captures")
    elif lost:
        rep.add(area, NEEDS, "EF lost on %d of %d stream(s): %s" % (len(lost), len(common), "; ".join(lost[:3])),
                "Marking is lost on a hop between the two captures. Check the switch port trust and "
                "any router or firewall rule that rewrites DSCP, from near to far.")
    elif not kept:
        rep.add(area, NOT, "nothing to compare: no EF audio at the near capture")
    elif nothing:
        rep.add(area, FINE, "EF kept on %d stream(s); %d had no EF at near to compare" % (kept, nothing))
    else:
        rep.add(area, FINE, "EF kept on all %d common stream(s)" % kept)
    calls = [c for c in near["sip"] if any(x["call_id"] == c["call_id"] for x in far["sip"])]
    if not calls:
        rep.add("SIP marking between near and far", NOT, "no SIP call appears in both captures")
        return
    bad = []
    for c in calls:
        n = {x["dscp"] for x in near["sip"] if x["call_id"] == c["call_id"]}
        f = {x["dscp"] for x in far["sip"] if x["call_id"] == c["call_id"]}
        if SIGNALLING_OK & n and not SIGNALLING_OK & f:
            bad.append(c["call_id"][:24])
    if bad:
        rep.add("SIP marking between near and far", NEEDS,
                "CS3/AF31 lost on %d SIP call(s), e.g. Call-ID %s" % (len(bad), bad[0]),
                "Signalling marking is lost on a hop between the two captures.")
    else:
        rep.add("SIP marking between near and far", FINE, "signalling marking kept on the SIP calls seen")


def _ef_share(pkts):
    return sum(1 for e in pkts if e["dscp"] in AUDIO_OK) / float(len(pkts))


def check_sip_pairs(rep, pairs, label, cut=0):
    area = "SIP ALG rewriting, %s" % label
    if cut:
        rep.add("SIP messages cut short", NOT, "%d message(s) cut short by the capture (snap length); "
                "the full message is needed to compare them" % cut)
    if not pairs:
        if not cut:
            rep.add(area, NOT, "no SIP message found in both captures, or none given")
        return
    verdicts = [sip_alg.compare(a, b) for a, b in pairs]
    if any(v["verdict"] == NEEDS for v in verdicts):
        bad = next(v for v in verdicts if v["verdict"] == NEEDS)
        rep.add(area, NEEDS, "; ".join(bad["needs"]),
                "Turn the SIP ALG or helper off on the router, then send the call again. Keep Content-Length "
                "and the body in step.")
    elif any(v["verdict"] == NOT for v in verdicts):
        v = next(x for x in verdicts if x["verdict"] == NOT)
        rep.add(area, NOT, "%d message pair(s) compared; changed: %s. %s" % (
            len(pairs), "; ".join(v["changed"]), v["note"]))
    else:
        rep.add(area, FINE, "%d message pair(s) compared; only normal proxy changes: %s" % (
            len(pairs), "; ".join(sorted({n for v in verdicts for n in v["normal"]})) or "none"))


def _note(st):
    return " (%s)" % st["udp_note"] if st.get("udp_note") else ""


def check_config(rep, label, text, family, keepalive, register, voice_vlan):
    fam, st = configs.read(text, family)
    if fam is None:
        rep.add("Config %s" % label, NOT, "family not recognised; give --family nftables, ios or routeros")
        return
    note = {"nftables": "nftables (text sample, not run on a live host)",
            "ios": "IOS-style (documentation-only sample, not tested on a device)",
            "routeros": "RouterOS-style (documentation-only sample, not tested on a device)"}[fam]
    alg, line = st["sip_alg"]
    area = "SIP ALG setting, %s" % label
    if alg == "on":
        rep.add(area, NEEDS, "SIP helper on (%s), %s" % (line, note),
                "Turn the SIP helper off on the router unless the PBX or SBC handles NAT for SIP itself.")
    elif alg == "off":
        rep.add(area, FINE, "SIP helper off (%s), %s" % (line, note))
    else:
        rep.add(area, NOT, "no SIP helper setting found in the config, %s" % note)

    timeout, tline = st["udp_timeout_s"]
    area = "UDP/NAT timeout, %s" % label
    refresh = keepalive if keepalive else register
    kind = "keepalive" if keepalive else "registration"
    if timeout is None:
        rep.add(area, NOT, "no UDP timeout found in the config")
    elif refresh is None:
        rep.add(area, NOT, "UDP timeout %ss found (%s), but no --keepalive or --register given" % (timeout, tline))
    elif timeout < refresh:
        rep.add(area, NEEDS, "UDP timeout %ss is shorter than the %ss %s interval: the NAT pinhole closes "
                "between refreshes%s" % (timeout, refresh, kind, _note(st)),
                "Raise the UDP timeout above the phone's %s interval, or shorten the interval." % kind)
    else:
        rep.add(area, FINE, "UDP timeout %ss, not shorter than the %ss %s interval%s" % (
            timeout, refresh, kind, _note(st)))

    dscp = {configs.dscp_of(v) for v in st["dscp"] if configs.dscp_of(v) is not None}
    area = "DSCP setting, %s" % label
    if 46 in dscp:
        rep.add(area, FINE, "EF (46) marking configured for audio (%s)" % note)
    elif st["dscp"]:
        rep.add(area, NOT, "marking set (%s), but no EF rule found: check audio is marked" % ", ".join(st["dscp"]))
    else:
        rep.add(area, NOT, "no DSCP marking found in the config")

    vl = [int(v) for v in st["vlan"] if str(v).isdigit()]
    area = "Voice VLAN setting, %s" % label
    if voice_vlan is not None and vl:
        if voice_vlan in vl:
            rep.add(area, FINE, "voice VLAN %d configured" % voice_vlan)
        else:
            rep.add(area, NEEDS, "config has VLAN(s) %s, voice VLAN is %d" % (
                ", ".join(map(str, vl)), voice_vlan), "Set the voice VLAN on the phone port and trunk.")
    elif vl:
        rep.add(area, FINE, "VLAN(s) %s in config (no --voice-vlan given to compare)" % ", ".join(map(str, vl)))
    else:
        rep.add(area, NOT, "no voice VLAN setting found in the config")


def render(rep, title):
    counts = {v: sum(1 for i in rep.items if i["verdict"] == v) for v in (FINE, NEEDS, NOT)}
    lines = ["# %s" % title, "",
             "**Result:** %d fine, %d needs work, %d could not be checked." % (
                 counts[FINE], counts[NEEDS], counts[NOT]), "",
             "| Area | Result | Detail |", "|---|---|---|"]
    for i in rep.items:
        lines.append("| %s | %s | %s |" % (i["area"], i["verdict"], i["detail"].replace("|", "/")))
    fixes, seen = [], set()
    for i in rep.items:
        # The same fix text found in both directions (near and far) is listed once.
        key = i["fix"] or i["detail"]
        if i["verdict"] == NEEDS and key not in seen:
            seen.add(key)
            fixes.append(i)
    if fixes:
        lines += ["", "## Priority fixes", ""]
        lines += ["%d. **%s:** %s" % (n, i["area"], i["fix"] or "review the detail above")
                  for n, i in enumerate(fixes, 1)]
    nots = [i for i in rep.items if i["verdict"] == NOT]
    if nots:
        lines += ["", "## Not checked", ""] + ["- **%s:** %s" % (i["area"], i["detail"]) for i in nots]
    lines += ["", "Read-only. Nothing was sent to the network, and no device or config was changed."]
    return "\n".join(lines) + "\n"


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--near", help="capture taken near the phones (classic pcap)")
    p.add_argument("--far", help="capture taken at the far end, for the same calls")
    p.add_argument("--config", action="append", default=[], help="router/firewall config text; repeat for more")
    p.add_argument("--family", choices=["nftables", "ios", "routeros"], help="config family (else detected)")
    p.add_argument("--sip-sent", help="one SIP message as sent (text file)")
    p.add_argument("--sip-recv", help="the same message as received (text file)")
    p.add_argument("--keepalive", type=int, help="phone NAT keepalive interval, seconds")
    p.add_argument("--register", type=int, help="registration refresh interval, seconds")
    p.add_argument("--voice-vlan", type=int, help="expected voice VLAN ID (0-4094)")
    p.add_argument("--clock", type=int, help="RTP clock rate for jitter (default: estimated from each stream)")
    p.add_argument("--json", action="store_true", help="print findings as JSON")
    p.add_argument("-o", "--output", help="write the report to a new file (never overwrites)")
    return p


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)
    if not (args.near or args.far or args.config or (args.sip_sent and args.sip_recv)):
        p.error("give at least one of --near, --far, --config or --sip-sent with --sip-recv")
    if bool(args.sip_sent) != bool(args.sip_recv):
        p.error("--sip-sent and --sip-recv go together")
    if args.voice_vlan is not None and not 0 <= args.voice_vlan <= 4094:
        p.error("--voice-vlan must be 0-4094")
    if args.keepalive is not None and args.keepalive <= 0 or args.register is not None and args.register <= 0:
        p.error("intervals must be positive seconds")
    if args.output and os.path.exists(args.output):
        p.error("%s already exists; choose a new file name" % args.output)
    for path in [args.near, args.far, args.sip_sent, args.sip_recv] + args.config:
        if path and not os.path.isfile(path):
            p.error("no such file: %s" % path)

    rep = Report()
    caps = {}
    for label, path in (("near", args.near), ("far", args.far)):
        if not path:
            continue
        try:
            packets, info = capture.read_capture(path)
        except capture.CaptureError as exc:
            rep.add("Capture %s" % label, NOT, str(exc))
            continue
        s = capture.summarise(packets)
        caps[label] = s
        skipped = {k: v for k, v in info["skipped"].items() if v}
        rep.add("Capture %s" % label, FINE, "%d frames read (%s)%s" % (
            info["frames"], info["link"], "; skipped " + ", ".join(
                "%s %d" % (k, v) for k, v in skipped.items()) if skipped else ""))
        check_dscp(rep, label, s)
        check_streams(rep, label, s, args.clock, args.voice_vlan)

    check_marking_between(rep, caps.get("near"), caps.get("far"))

    pairs, cut = [], 0
    if args.sip_sent and args.sip_recv:
        with open(args.sip_sent, encoding="utf-8", errors="replace", newline="") as a, \
                open(args.sip_recv, encoding="utf-8", errors="replace", newline="") as b:
            pairs.append((a.read(), b.read()))
    elif "near" in caps and "far" in caps:
        pairs, cut = sip_alg.pair_messages(caps["near"]["sip"], caps["far"]["sip"])
    check_sip_pairs(rep, pairs, "near vs far" if not args.sip_sent else "given messages", cut)

    for path in args.config:
        try:
            with open(path, encoding="utf-8", errors="replace", newline="") as fh:
                text = fh.read()
        except OSError as exc:
            rep.add("Config %s" % os.path.basename(path), NOT, "cannot read: %s" % exc.strerror)
            continue
        check_config(rep, os.path.basename(path), text, args.family, args.keepalive, args.register,
                     args.voice_vlan)

    if args.json:
        out = json.dumps({"items": rep.items, "exit": rep.exit_code()}, indent=2)
    else:
        out = render(rep, "Voice-ready network audit")
    if args.output:
        with open(args.output, "x", encoding="utf-8") as fh:
            fh.write(out)
    print(out, end="")
    return rep.exit_code()


if __name__ == "__main__":
    sys.exit(main())
