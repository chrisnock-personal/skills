---
name: safe-linux-patching
description: Check and plan OS updates on Linux servers safely. Shows pending updates on Debian/Ubuntu (apt), Fedora/RHEL/Rocky/Alma (dnf) and openSUSE/SLES (zypper), split into security and other updates, with held, locked or excluded packages; tells whether a reboot or service restarts are needed (running vs installed kernel, needs-restarting, needrestart, /var/run/reboot-required); and plans the change with backups, a maintenance window, a canary host, checks afterwards and per-distro roll-back. Read-only by default, with a bundled stdlib Python report (text or JSON) that also runs over SSH for many hosts. Use when someone asks what updates a server needs, whether it needs a reboot, or how to patch one or many Linux hosts without breaking them.
license: MIT
compatibility: Python 3.9+ on the target host for the status report (no extra packages). apt, dnf (4 or 5) or zypper. OpenSSH for many hosts. needrestart (Debian/Ubuntu) and dnf-plugins-core (RHEL family) make the restart checks complete but are optional.
---

# Safe Linux patching

Find out what a host needs, agree a plan with its owner, then patch one host at a time with a way back.

## When to use

- "What updates does this server need? Any security ones?"
- "Does it need a reboot?" or "Which services still run old libraries?"
- "Patch these hosts" or "plan this month's patching".
- An update went wrong and someone needs to roll back.

Not for image-based systems (rpm-ostree, Fedora Atomic, transactional-update on MicroOS/SLE Micro, Ubuntu Core), containers (rebuild the image instead) or Windows/macOS.

## Ground rules

1. **Read-only by default.** Checking status changes nothing. `--refresh` only updates the package metadata cache; use it when the cache is old or missing.
2. **Ask before any change.** Never install, upgrade, remove, hold or unhold a package, restart a service or reboot without a clear yes from the host's owner, for that host and that action. "Check the servers" is not a yes to patch them.
3. **Show the plan first.** Before asking, show the list of packages, whether a reboot follows, the window and the way back.
4. **Stop on surprises.** If a preview wants to remove packages, pulls in many new ones, or touches something held, stop and ask.

## 1. Check status

Run the bundled report on the host (root gives the most complete answer, `sudo -n` avoids a password prompt hanging):

```bash
sudo python3 scripts/patch_status.py            # text
sudo python3 scripts/patch_status.py --json     # for tools and many hosts
sudo python3 scripts/patch_status.py --refresh  # fetch fresh metadata first
```

| Exit | Meaning |
|---|---|
| 0 | Up to date, reboot known not needed, no restarts pending |
| 1 | Needs attention: updates pending, unexpected kept-back packages, reboot needed or unknown, or service restarts needed |
| 2 | Usage error |
| 3 | Could not check (no supported package manager, no metadata cache: try `--refresh`) |

The report lists each update as `security` or `other` (with advisory severity where the distro publishes it), flags kernel packages, and lists held/locked/excluded and kept-back packages. Read the `warnings`: they say which checks could not run (not root, missing `needrestart`, missing `needs-restarting`, no `lsof` for `zypper ps`). An unknown answer is reported as unknown, never as "no". Exit 0 is only given when every check that ran said "no"; an unknown reboot answer exits 1, so read the `reboot needed:` line and warnings before calling a host all clear.

Without the script, the same checks by hand:

| | Debian/Ubuntu | Fedora/RHEL family | openSUSE/SLES |
|---|---|---|---|
| Refresh metadata | `apt-get update` | `dnf makecache` | `zypper refresh` |
| Pending updates | `apt-get -s upgrade` (simulation) | `dnf check-upgrade` (exit 100 = updates) | `zypper list-updates` |
| Security only | lines from a `*-security` pocket | `dnf updateinfo list --updates` (dnf4), `dnf advisory list --updates` (dnf5) | `zypper list-patches --category security` |
| Held/locked | `apt-mark showhold` | `exclude=` in `/etc/dnf/dnf.conf` and `.repo` files, `dnf versionlock list` | `zypper locks` |
| Reboot needed | `/var/run/reboot-required` (+ `.pkgs`), `needrestart -b` (`KSTA` 2 or 3 = yes, 1 = no, 0 = unknown) | `dnf needs-restarting -r` (exit 1 = yes) | `zypper needs-rebooting` (exit 102 = yes) |
| Services to restart | `needrestart -b` (`NEEDRESTART-SVC`) | `dnf needs-restarting -s` | `zypper ps -s` |

Limit on dnf: `dnf versionlock list` and `dnf needs-restarting` run without `-C`, so a user with no dnf cache is not told "reboot needed" by a cache error. If the reboot or hold check cannot run, the report warns and the reboot line stays "unknown".

Points that trip people up:

- **Kept back** (apt): `upgrade` will not install new dependencies or remove packages, so kernel meta packages and some library transitions stay back. Held packages also show here. Find out why before using `full-upgrade`.
- **Phased updates** (Ubuntu): some updates are offered to a share of machines first. The report lists them under `phased`; they arrive on their own, so don't force them on production.
- **Kernel**: compare `uname -r` with the newest `/boot/vmlinuz-*`. A newer installed kernel means a reboot is due, even if no tool says so.
- **Stale metadata**: no updates listed can mean the cache is old. Check the date or run with `--refresh`.
- **End-of-life releases** get no security updates at all. Check the release is still supported before saying "up to date".

## 2. Plan

Agree these with the owner before touching anything:

1. **Scope**: which hosts, security-only or everything, kernel or not.
2. **Backup or snapshot first**: a VM/cloud snapshot, an LVM/ZFS/Btrfs snapshot (`snapper` on openSUSE does this around zypper by itself), or at least a tested backup of data and config. Write down which one exists.
3. **Window**: when users will notice least, with time to roll back inside it. Note who to call.
4. **Canary**: patch one host that is like the rest but less critical. Run it for a while (hours for a quick fix, a day or more for a big kernel or library jump) and check it before the rest.
5. **Batches**: then the rest in batches small enough to lose. Never all members of a cluster or HA pair at once: drain one, patch, check, re-add, then the next.
6. **Reboot plan**: if a reboot is needed, have console access (IPMI, cloud console, hypervisor) in case it does not come back.
7. **Checks afterwards**: the list in step 4 below, written down per host role.

Template for the plan to show the owner:

```text
Hosts:     web1.example.com (canary), web2..web4.example.com (batch 1)
Change:    12 security updates (openssl, glibc, ...), kernel 6.1.0-28 -> 6.1.0-31, reboot needed
Backup:    VM snapshot before start, removed after 7 days
Window:    Tue 02:00-04:00 UTC; canary Mon 02:00
Checks:    nginx and app service active, HTTP 200 on /health, no new errors in journal
Rollback:  restore snapshot, or boot previous kernel / dnf history undo
Needs yes: install updates and reboot on these 4 hosts
```

## 3. Apply (only after a yes)

Preview first, then apply the same set. Keep a log of the output.

**Debian/Ubuntu**

```bash
apt-get update
apt-get -s upgrade                       # preview
apt-get upgrade                          # or: unattended-upgrade -d (security pockets only)
unattended-upgrade --dry-run -d          # preview of a security-only run
```

Use `full-upgrade` only when the owner accepts the extra installs/removals it lists.

**Fedora/RHEL family**

```bash
dnf upgrade --security --assumeno        # preview, security only
dnf upgrade --security                   # or: dnf upgrade (everything)
dnf history list | head                  # note the transaction ID for roll-back
```

**openSUSE/SLES**

```bash
zypper patch --category security --dry-run
zypper patch --category security         # or: zypper patch (all needed patches)
```

Use `zypper dup` only for distribution upgrades on Tumbleweed or by explicit choice.

## 4. Check afterwards

- Re-run the report: no pending updates in scope, no unexpected kept-back.
- Reboot if needed (with a yes), then confirm `uname -r` is the new kernel.
- Services: `systemctl --failed` is empty; the role's services are `active`; restart what the report lists under services to restart (with a yes).
- Logs: `journalctl -p err -b` for new errors since boot; the app's own health check.
- Then move on to the next batch.

## 5. Roll back

Prefer restoring the snapshot when one exists and data has not changed since. Otherwise:

| | Undo a package update | Stop it coming back |
|---|---|---|
| Debian/Ubuntu | `apt-get install pkg=OLD_VERSION` (old .debs from `/var/cache/apt/archives` or snapshot.debian.org) | `apt-mark hold pkg`, or a pin in `/etc/apt/preferences.d/` with `Pin: version OLD_VERSION` and `Pin-Priority: 1001` |
| Fedora/RHEL | `dnf history undo ID` (whole transaction) or `dnf downgrade pkg` | `exclude=pkg` in `/etc/dnf/dnf.conf` or `dnf versionlock add pkg` (dnf-plugins-core) |
| openSUSE/SLES | `snapper rollback` (Btrfs root) or `zypper install --oldpackage pkg-OLD_VERSION` | `zypper addlock pkg` |
| Any | Boot the previous kernel from the boot menu; kernels are installed side by side, so the old one stays | Set the default with `grub-set-default` / `grubby --set-default` |

Downgrades of libraries such as glibc or openssl can break other packages: prefer the snapshot for those. Record every hold or lock you add, and remove it once the fixed version ships.

## Many hosts over SSH

Read-only loop: copies nothing, saves one JSON report per host, then prints a table.

```bash
mkdir -p report
while read -r host; do
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" 'sudo -n python3 - --json' \
    < scripts/patch_status.py > "report/$host.json" 2> "report/$host.err"
  echo "$host exit $?"      # 0 clean, 1 needs attention, 3 check failed
done < hosts.txt
python3 scripts/patch_status.py --summarize report/*.json
```

Don't add `ssh -n`: the script is sent on stdin. A host that failed shows as `ERROR` in the table, and `--summarize` exits 3 when any report is missing or broken. Run hosts one at a time like this, or with `xargs -P` for many, but keep changes (step 3) in batches as planned.

[Fleetwright](https://github.com/chrisnock-personal/fleetwright) is an optional tool for the same checks across a fleet with stored history. It is not needed for anything here.

## Reporting

Lead with the answer per host, then the evidence:

```text
web1.example.com  Debian 12  12 updates (12 security), reboot needed (kernel 6.1.0-28 running, 6.1.0-31 installed)
  held: postgresql-15 (owner pinned on purpose)
  warnings: needrestart not installed, services not checked
Suggested: patch in Tuesday window after the canary; needs a yes to install and reboot.
```

Say which checks were unknown and why, and what was not done (nothing is changed without a yes).

## Limits

- Classifies security updates from the distro's own data: apt by `-security` pocket (third-party repos look like "other" unless they use such a pocket), dnf and zypper by advisories. Repos without advisory metadata show everything as "other".
- Does not look up CVEs or exploitability; read the distro's advisory for that.
- Kernel check reads `/boot`; in containers and on some appliances it is unknown.
- Service-restart checks need `needrestart`, `dnf needs-restarting` (dnf-plugins-core) or `lsof` for `zypper ps`; without them the report says "not checked".
- Not run as root, some answers can be incomplete (the report warns).
- Image-based and immutable systems, third-party packages (snap, flatpak, pip, vendor installers) and firmware updates (`fwupdmgr`) are out of scope.
