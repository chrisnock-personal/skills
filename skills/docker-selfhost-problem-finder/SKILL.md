---
name: docker-selfhost-problem-finder
description: Find why a Docker, Podman or Compose app will not start or cannot be reached. Checks port clashes, missing environment values, volume permissions and SELinux labels, failing health checks, DNS and network-name mix-ups, apps listening only on 127.0.0.1 inside the container, restart loops and out-of-memory kills, full disks and inodes, and images built for another CPU. Works from a compose file plus saved inspect, log and df output, or on a live host with read-only commands only. Gives the evidence, the likely cause and the smallest fix for each problem. Never starts, stops, pulls, removes or changes anything, and never prints secret values.
compatibility: Python 3.9+ (standard library only). Works with Docker and Podman. Live mode needs the docker or podman command and read access to the engine. No network.
---

# Docker and self-hosting problem finder

Most self-hosted apps fail for a short list of reasons, and the answer is in the logs and the container state. This check reads that evidence and says which reason fits, with the smallest fix. It never repairs anything on its own.

## Before anything

1. **Ask what is wrong, in one line**: "will not start", "cannot reach it", or "keeps restarting". Ask for the compose file if one exists.
2. **Pick a way in**:
   - *Saved output* (safest, works on any machine): the compose file, `inspect` JSON, logs per container, `df` output. Pass `--selinux` from `getenforce` to check SELinux labels. Live mode reads `getenforce` itself, so labels are checked there without `--selinux`.
   - *Live host*: `--live` reads the engine with fixed read-only commands only (`ps`, `inspect`, `logs`, `image inspect`, `df`, `uname -m`, `getenforce`).
3. **Secrets stay out.** Values of environment variables whose names look secret (such as `PASSWORD`, `TOKEN`, `KEY`, `LOGIN`), passwords in URLs and tokens in logs or command lines are hidden in every output. Variable names are shown; values are not. Still, do not paste the compose file or logs into a chat without checking them first.

## Run it

Saved output:

```bash
python3 scripts/find_problems.py --compose compose.yaml --env-file .env \
  --inspect inspect.json --image-inspect image-inspect.json \
  --logs web=logs-web.log --logs db=logs-db.log \
  --df df.txt --df-inodes dfi.txt --host-arch x86_64 --selinux Enforcing
```

Live host (read-only):

```bash
python3 scripts/find_problems.py --live --compose compose.yaml
```

Add `--json` for data, or `-o report.md` to write a new file (it never overwrites one).

If you have one `inspect` file per container, repeat `--inspect` once for each container, for example `--inspect web.json --inspect db.json`. The listen-address check runs for every container, with or without published ports.

How to get the saved output (all read-only):

```bash
docker compose config --format json > compose.json     # or keep compose.yaml
docker inspect $(docker ps -aq --no-trunc) > inspect.json
docker logs --tail 300 NAME > logs-NAME.log 2>&1
docker ps -a --format json > ps.json
df -PT > df.txt ; df -iPT > dfi.txt ; uname -m ; getenforce
```

Podman works the same way with `podman` in place of `docker`.

## Exit codes

0 nothing wrong in what was checked. 1 something needs work. 2 wrong use. 3 something could not be checked. **Never read 3 as fine.** Say what was not checked. A "fine" verdict lists its skipped checks too, for example SELinux labels when `--selinux` is not given.

## What each result means

Every check gives one of three results:

- **Needs work**: the evidence shows the problem. Give the evidence line, the likely cause and the smallest fix.
- **Fine**: the evidence was read and shows no problem. "Fine" is never given for something that was not seen.
- **Could not be checked**: the evidence was missing or unreadable. Say what to supply.

| Check | Needs work when | Smallest fix |
|---|---|---|
| Port clash | two containers or services publish the same host port and both would start (running or `created`) | give one another host port. A stopped leftover (`exited`) only matters if both are started: "could not be checked" |
| Environment values | logs name a missing variable, or compose uses `${NAME}` with no default and it is not set | set it in `.env` or the shell, or give a default |
| Volume permissions | "permission denied" in logs (owner problem). SELinux labels: with enforcing SELinux (`--selinux`, or read live), a bind mount with no `:z`/`:Z` label is "needs work" on Docker, which records the label. On Podman, inspect never records it, so the result is "could not be checked" unless a denial shows in the logs | fix the host folder owner, or add the label |
| Health check | reported unhealthy | run the health command by hand and fix what it reports |
| DNS and network names | logs say a name cannot be resolved, or two services that refer to each other share no network | put them on one network; check the name |
| Listen address (with or without published ports) | logs show 127.0.0.1 or localhost, or a variable says so. Published ports with no such evidence: "could not be checked" (the skill does not run a probe; the fix gives the host `curl` to run by hand) | bind to 0.0.0.0 |
| Restart loop, exit code, memory | restarts keep climbing, exit codes other than 0, OOM kill | read the last logs; fix the reason; raise the limit |
| Disk and inodes | any filesystem at 95% or more, or "No space left on device" | free space; do not prune blindly |
| CPU type | image CPU differs from the host, or "exec format error" | use an image or `platform:` for this CPU |

## What it does not do

- It does not start, stop, restart, pull, build, prune, remove or change anything, and it does not run commands inside containers.
- It cannot see the listen address of a running app without a command inside the container, and it does not run the host `curl` probe itself. Without logs or variables that show it, a published port is "could not be checked"; run the probe the fix names to settle it.
- `include`, `extends` and `profiles` are not read. Each one is reported as "could not be checked", naming the service (or the top level) and the key, so no service vanishes silently. `profiles` means only the active profile runs, but this reader checks every service. For a full picture, pass `docker compose config --format json` output instead.
- It reads only compose files written in simple YAML. Anchors, tags, block scalars (`|`, `>`), multi-line flow values and tabs are refused, and the report says "could not read line N". Use `docker compose config --format json` output instead when that happens.
- A compose-only run (no inspect, no logs) reads the bind mounts for SELinux labels, but cannot see folder owners or permission errors. It says so as "could not be checked".
- `--logs NAME=FILE` keys must match a container name or service name. Any other key is reported as "could not be checked" and its log is not used.
- The summary line counts findings, not containers. One container can give several findings.
- It does not follow a tunnel, reverse proxy, firewall or cloud load balancer. A "fine" result covers the container, not the whole route to the user.

## Fixing

Propose each change as old line and new line. Do not restart, recreate or reload without the owner's yes. Recreating a container can lose data in an anonymous volume; check first.
