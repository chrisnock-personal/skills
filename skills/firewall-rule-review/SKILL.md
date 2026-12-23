---
name: firewall-rule-review
description: Review exported firewall rules read-only and rank what is risky - shadowed rules that can never match, allow-any rules, management, SIP or database ports open to the world, and unused chains or objects. Use when someone asks to review, audit or sanity-check nftables, iptables or pf rules, or a CSV export from another firewall. It suggests changes and never applies them.
compatibility: Python 3.9+ (standard library only). Accepts nftables (`nft list ruleset`), iptables-save, pf.conf and a generic CSV. Read-only; no root and no network access needed.
---

# Firewall rule review

Read a firewall export, quote the risky rules, rank them, and leave the firewall alone.

## When to use

- Before an audit, a go-live or a change review.
- After a migration or a vendor change, to spot rules that no longer do anything.
- When a manager asks "is anything open to the internet?".
- Not for proving that traffic is blocked: that needs a live test from the outside. This reviews what the rules say.

## Method

1. **Get an export, never a live edit.** Ask the owner to export the rules:
   - nftables: `nft list ruleset > ruleset.nft`
   - iptables: `iptables-save > iptables.txt` (and `ip6tables-save` for IPv6)
   - pf: copy `/etc/pf.conf` and any included files into one file
   - anything else: a CSV with an `action` column and, where known, `proto`, `src`, `dst`, `sport`, `dport`, `chain`
2. **Run the review:**
   ```bash
   python3 scripts/fw_review.py ruleset.nft          # text, ranked
   python3 scripts/fw_review.py iptables.txt --json  # for a ticket or dashboard
   ```
   The format is detected from the content; `--format nftables|iptables|pf|csv` forces it.
3. **Check each finding against the quoted rule.** A review is a hint, not a verdict: a rule that looks broad may sit behind a default-drop policy or a separate upstream firewall. Read the whole chain before calling something a hole.
4. **Rank and report.** High first. For each one give the rule, what it allows, who could reach it, and the smallest fix (narrow the source, add a port, delete a shadowed rule). Say clearly that nothing was changed.
5. **Never apply a change.** Do not run `nft`, `iptables`, `pfctl` or an edit of the file unless the owner asks for that separately and confirms.

### What the review reports

| Finding | Severity | Why it matters |
|---|---|---|
| Allow from any to any, no port limit | high | everything is reachable on that chain |
| Allow from any source, no port limit (to a limited destination) | high | every service on that address is reachable |
| Management port exposed to any source (SSH, RDP, SNMP, VNC, WinRM, Kubernetes API) | high | a login prompt for the whole internet |
| SIP port exposed to any source | high | toll fraud and scanning; SIP should come from the provider or a known net |
| Database port exposed to any source | high | data loss if the service has a weak password |
| Allow from any source on a port set (the ports are named, whatever the destination; ports in a list are all shown, not only the known ones) | medium | needs a source limit unless it is a public service |
| Wide port range (over 1024 ports) open to any source | medium | usually RTP media on a phone system; the services inside the range are named, but not reported as high |
| Allow with no port limit from a limited source (input) | medium | fine for a trusted network, so check every address in it |
| Allow to any destination, no port limit | medium | egress is wide open |
| Built-in INPUT or FORWARD chain with an ACCEPT policy | medium | traffic no rule matches is let in |
| Rule shadowed by an earlier terminal rule | low | it never matches: dead weight that misleads the next reader. A shadowed rule is reported only as shadowed, never as an exposure |
| Chain or set never referenced | low | leftover from an old change |
| Chain only reached from chains that are never used | low | its rules are not judged until something jumps there |

Each rule appears once: several problems with the same rule are joined at the highest severity, so the count is a count of rules, not of problems.

## Limits

- Static review only: it does not send a packet, so it cannot prove a port is reachable.
- The parsers understand the common syntax of each format, not every extension: NAT, macros inside sets, variables used in odd places and vendor-specific modules may be missed. A rule with a match it does not model (a rate limit, a named set, a negation, an owner or mark match) is never used to shadow another rule, and the output says how many rules were only partly read.
- Rules in different tables are kept apart, even when their chain names are the same. An `iptables-save` and an `ip6tables-save` pasted into one file are kept apart too.
- A user chain is judged with the matches of the rules that jump to it: a chain reached only from `tcp dport 84` is judged as port 84, and a chain reached only from a trusted source is not "open to any source". A chain that no built-in (or hooked) chain reaches is listed, not judged. If the export has no built-in chain at all (a pasted fragment), every chain is judged on its own.
- Broadcast and multicast-only rules (`-d 255.255.255.255`, `pkttype`, `addrtype --dst-type`, `fib daddr type`) are not exposures, and never shadow unicast rules.
- An ACCEPT policy is only reported on INPUT and FORWARD in the filter table; OUTPUT and NAT chains accept by default on purpose.
- Negated matches are not used to shadow other rules (a `!` match makes "covers" unsafe), so some dead rules are only found by hand. An allow with a negated match (`! -s 192.0.2.0/24`) is judged as open to everything else, and the finding says "all except" that match.
- Rules for traffic the host sends (OUTPUT, POSTROUTING, pf `out`) are not reported for a port set: that port is on the other host.
- pf is read as last-match-wins: an earlier pf rule only shadows another when it has `quick`.
- A default-drop policy is shown as a policy, not counted as a rule. A broad allow above it is still reported, and a built-in chain whose policy is ACCEPT is reported too.
- It reads only the file it is given: included files must be pasted in.
