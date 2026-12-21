---
name: mtu-blackhole-finder
description: Diagnose the "small pages load, big ones hang" fault on VPNs, tunnels, overlays and container networks, where packets above some size silently disappear. Runs a read-only probe that finds the largest working packet to a target with the don't-fragment bit set, shows where bigger ones are dropped (a black hole, an ICMP "fragmentation needed" answer, or a local limit), and checks this host's interface MTUs for overlay and bridge mismatches. Recommends an MTU value and TCP MSS clamp rule without applying them. Use when TLS handshakes, large downloads or SSH sessions stall while small requests work over WireGuard, IPsec, VXLAN, GRE, podman, docker or Kubernetes networks.
license: MIT
compatibility: Linux with iputils ping (uses ping -M do) and Python 3.9+ standard library only. Reads /sys/class/net and /proc/net/route. Measures IPv4 only; the target must answer ICMP echo.
---

# MTU black-hole finder

Find the largest packet that really crosses a path, and where bigger ones vanish, before changing any MTU.

## When to use

- Small requests work, large ones hang: pages stall after the first few packets, TLS handshakes never finish, `scp` freezes at the same point
- It started after a VPN, tunnel, overlay or container network was added or changed
- Works from one network and fails from another, or only over one interface
- Someone asks what MTU to set on a VPN, bridge or container network

## Why it happens

| Cause | What you see in the probe |
|---|---|
| A router on the path needs a smaller MTU and sends ICMP "fragmentation needed", but a firewall blocks that ICMP | Silent drop above a size: **black hole** |
| Overlay adds headers but keeps the full MTU (for example WireGuard at 1500) | Silent drop above the underlay size minus overhead, plus the local check flags it |
| A router reports the smaller MTU correctly | Probe reports the advertised MTU; the host should honour it |
| This host's own interface or a bridge member is smaller | Local refusal; the local check shows the interface |

## The method

1. **Name the symptom** and the destination that fails (one site, one service, all traffic).
2. **Confirm the pattern:** a small ping works, a large one does not. Run the probe.
3. **Read the probe:** largest working MTU, first failing MTU, and what answered it (silence, ICMP, or this host).
4. **Check the local overlays:** the probe lists interface MTUs and flags tunnels above their underlay minus overhead, and bridge members that differ.
5. **Apply one fix** (MTU or MSS clamp, or allow ICMP type 3 code 4), only with the owner's go-ahead.
6. **Confirm:** run the probe again, then load the page or transfer that failed.

## Run the probe

`scripts/mtu_probe.py` sends ICMP echo requests with the don't-fragment bit set. It changes nothing.

```bash
python3 scripts/mtu_probe.py 198.51.100.7            # text report
python3 scripts/mtu_probe.py vpn-gw.example.com --max-mtu 1420 --timeout 1
python3 scripts/mtu_probe.py 198.51.100.7 --json      # for further processing
```

Each probe waits up to `--timeout` seconds, and the search takes about 11 probes, so a black hole takes roughly 10 to 20 seconds.

| Exit code | Meaning |
|---|---|
| 0 | No fault found |
| 1 | A black hole, path limit, local limit or interface mismatch was found |
| 2 | Usage error |
| 3 | Probe could not run: `ping` missing, or the target does not answer ICMP echo |

### Reading the answer

| Probe result | Meaning | Next step |
|---|---|---|
| BLACK HOLE (silent above a size) | ICMP frag-needed blocked on the path or here | Allow ICMP type 3 code 4, or clamp the MSS on the tunnel |
| a router reported MTU X | Path MTU is X and the host learned it | Set the tunnel or host MTU to X, or clamp MSS to X - 40 |
| already limits packets to this target to MTU X | A path MTU learned earlier, or an MTU set on the route | Check `ip route get <target>`, then treat X as the path MTU |
| interface limits packets to MTU X | This host's own MTU is the limit | Check the interface MTU and the bridge members |
| overlay above underlay minus overhead | Tunnel MTU too high for its underlay | Lower the tunnel MTU to the value shown |
| bridge member differs | Frames bigger than one member are dropped | Set every member and the bridge to the same MTU |

The kernel remembers a learned path MTU for each destination, for about 10 minutes by default. While it is cached, later probes fail locally with "Message too long". The probe then says the limit was most likely learned earlier, and still exits 1 because the path limit is still there. `ip route get <target>` shows the remembered value (`mtu 1400 expires ...`).

## Suggested fixes (never applied)

The probe prints fixes for you to review. Typical ones:

- **Lower the MTU** of the interface or tunnel that is the bottleneck: `ip link set dev <iface> mtu <value>`. Use the probe's path MTU, minus overhead for tunnels.
- **Clamp TCP MSS** on the host that routes into the tunnel, so TCP never sends packets too big for the path. MSS = path MTU - 40 (IPv4 and TCP headers, no options): `iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu`. Use the firewall's own syntax on nftables or firewalld.
- **Allow ICMP type 3 code 4** (fragmentation needed) through every firewall on the path, both directions, so senders learn the smaller size.

Typical overhead used for tunnel checks, IPv4 underlay: WireGuard 60 bytes, VXLAN 50, GRE 24, IPIP 20. Other tunnels (such as a VPN's own tun device) are reported as unknown: check their own MTU setting.

## Test it without a lab

To recreate the fault in podman, make a network with a smaller MTU and route through a router that drops its own ICMP:

```bash
podman network create --subnet 10.250.2.0/24 --opt mtu=1400 mtutest-b
# Router on net A and net B; on the router: iptables -A OUTPUT -p icmp --icmp-type fragmentation-needed -j DROP
# Client on net A, default route via the router. Then run the probe inside the client.
```

Remove the containers and networks when done (`podman rm -f`, `podman network rm`).

## Reporting

Give the user:

1. The symptom and the destination that failed
2. The probe result: largest working MTU, first failing MTU, what answered it
3. Local findings: interfaces, default route, overlay or bridge mismatches
4. The single fix to try first, and whether it was applied (it should not be without a go-ahead)
5. How to confirm: probe again, then load the page or transfer that failed

Do not change MTUs, routes, sysctls or firewall rules without the owner's go-ahead.

## Limits

- IPv4 only, and needs a target that answers ICMP echo. A target that blocks ping cannot be measured, so use one that answers.
- Linux with iputils ping (`ping -M do`). Other systems use different ping flags.
- The probe sees packets from this host only. A black hole in one direction shows up only if the reply path is also affected.
- A flaky path can move the boundary between runs; re-run the probe to check.
- It does not find the router that drops the packets, only the size at which they vanish.
