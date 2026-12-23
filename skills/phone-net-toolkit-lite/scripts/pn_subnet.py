"""Subnet calculator for IPv4 and IPv6, with an optional membership check."""
import argparse
import ipaddress

from pn_common import emit, fail


def describe(spec, members=()):
    try:
        iface = ipaddress.ip_interface("/".join(spec.split()) if " " in spec.strip() else spec.strip())
    except ValueError as exc:
        fail("not an address or network: %s (%s)" % (spec, exc))
    net = iface.network
    lines = ["Network:   %s" % net]
    if net.version == 4:
        lines.append("Netmask:   %s (wildcard %s)" % (net.netmask, net.hostmask))
        if net.prefixlen >= 31:
            first, last, usable = net[0], net[-1], net.num_addresses
        else:
            first, last, usable = net[1], net[-2], net.num_addresses - 2
            lines.append("Broadcast: %s" % net.broadcast_address)
        lines.append("Usable:    %s - %s (%d)" % (first, last, usable))
    else:
        lines.append("Range:     %s - %s (%d addresses)" % (net[0], net[-1], net.num_addresses))
    for member in members:
        try:
            inside = ipaddress.ip_address(member) in net
        except ValueError:
            fail("not an address: %s" % member)
        lines.append("%s is %s this network" % (member, "inside" if inside else "NOT inside"))
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("network", help="192.0.2.10/27, '192.0.2.10 255.255.255.224' or 2001:db8::/48")
    ap.add_argument("check", nargs="*", help="addresses to test for membership")
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    emit(describe(args.network, args.check), args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
