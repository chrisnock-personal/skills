# Agent skills

Skills for AI agents (Claude Code, Codex, Cursor and others that read the open [Agent Skills](https://agentskills.io) `SKILL.md` format). Each skill is a folder with a `SKILL.md` and, where useful, a small script that needs nothing beyond Python's standard library or bash.

| Skill | What it does |
|---|---|
| [sip-troubleshooting](skills/sip-troubleshooting/SKILL.md) | Diagnose failing or bad-sounding SIP/VoIP calls, and check a packet capture for NAT, one-way audio, codec, ACK, loss and jitter problems |
| [keypad-tone-troubleshooting](skills/keypad-tone-troubleshooting/SKILL.md) | Find lost, ignored or doubled keypad presses (DTMF) on SIP calls: RFC 4733 vs SIP INFO vs in-band, payload type mismatches between legs, truncated or duplicated key events |
| [mtu-blackhole-finder](skills/mtu-blackhole-finder/SKILL.md) | Find the largest working packet to a target and where bigger ones vanish (black holes, ICMP frag-needed, local MTU limits), plus overlay and bridge MTU mismatches on this host. Read-only; recommends MTU and MSS fixes without applying them |
| [clean-squash-merge](skills/clean-squash-merge/SKILL.md) | Squash-merge a GitHub PR safely, retarget stacked PRs, and keep AI/bot credit lines out of the commit message |
| [local-ci-run](skills/local-ci-run/SKILL.md) | Run a GitHub Actions workflow's jobs locally in podman or docker when Actions is unavailable, with an honest pass/fail summary for the PR |
| [safe-linux-patching](skills/safe-linux-patching/SKILL.md) | Check pending updates (security vs other, held packages) and reboot/restart needs on apt, dnf and zypper hosts, then plan and roll back patching safely; read-only report over SSH for many hosts |
| [caller-id-verification](skills/caller-id-verification/SKILL.md) | Check the caller ID signature (STIR/SHAKEN) of a call offline, from a capture, a SIP log or a pasted Identity header, and whether it can explain a spam label |
| [voice-ready-network-audit](skills/voice-ready-network-audit/SKILL.md) | Check whether a network is ready for IP phones, from captures and router or firewall configs: voice marking, SIP ALG rewriting, NAT timeouts, voice VLAN, loss and jitter. Read-only and offline |
| [phone-net-toolkit-lite](skills/phone-net-toolkit-lite/SKILL.md) | Offline basics: summarise a SIP log, read SDP, calculate subnets and tidy phone numbers to E.164 |
| [phone-system-certificates](skills/phone-system-certificates/SKILL.md) | Checks phone system certificates over SIP TLS and HTTPS or from files, read-only: expiry, wrong name, missing intermediate, wildcards, missing SNI, and a renewed certificate that is not in use yet |
| [docker-selfhost-problem-finder](skills/docker-selfhost-problem-finder/SKILL.md) | Finds why a Docker, Podman or Compose app will not start or cannot be reached: port clashes, missing settings, volume permissions and SELinux labels, failing health checks, DNS and network-name mix-ups, loopback-only listen addresses, restart loops, full disks and wrong CPU images. Read-only; hides secret values |
| [firewall-rule-review](skills/firewall-rule-review/SKILL.md) | Reviews nftables, iptables, pf or CSV firewall exports read-only: shadowed rules, allow-any, exposed management/SIP/database ports, unused chains |
| [incident-report](skills/incident-report/SKILL.md) | Turns Linux and phone-system outage logs into one timeline and a blameless report draft, with a source line for every event and no guessed causes |
| [sip-trace-cleaner](skills/sip-trace-cleaner/SKILL.md) | Prepares a SIP text log for sharing: fake numbers, names and addresses, secrets and free text dropped, with a list of changes. Text logs only; never promises a file is clean |
| [app-store-checklist](skills/app-store-checklist/SKILL.md) | Checks App Store and Google Play listing text, image sizes and privacy label gaps before you submit. Offline; limits are dated |
| [product-brief-writer](skills/product-brief-writer/SKILL.md) | Turns rough notes into a one-page brief and lists what the notes do not answer |
| [design-token-exporter](skills/design-token-exporter/SKILL.md) | Exports the colours, fonts and spacing a project already uses as CSS variables, a Tailwind theme or JSON tokens, and shows nearly identical colours |

Skills that drive one of my tools live in that tool's repo, next to the code they describe:

- [skyfarer](https://github.com/chrisnock-personal/skyfarer): `cloud-status-check` (public cloud status feeds by region) and `skyfarer`
- [wanshape](https://github.com/chrisnock-personal/wanshape): `network-impairment-testing` (add latency, loss and jitter to test apps under bad networks)

## Install

Copy a skill folder into your agent's skills folder. For Claude Code:

```bash
git clone https://github.com/chrisnock-personal/skills.git
cp -r skills/skills/sip-troubleshooting ~/.claude/skills/
```

The agent loads the skill when a task matches its description.

## Layout

```text
skills/<name>/SKILL.md       instructions and frontmatter (name, description, license, compatibility)
skills/<name>/scripts/       helper scripts the skill runs
tests/                       offline tests for the scripts
```

## Tests

```bash
python3 -m unittest discover -s tests -v
shellcheck skills/*/scripts/*.sh
```

## License

MIT
