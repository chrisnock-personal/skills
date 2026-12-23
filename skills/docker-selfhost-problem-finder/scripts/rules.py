"""The checks. Each returns findings with one status: "fine", "needs work" or "could not be checked".

"fine" is only given when the evidence was read (for example, logs were supplied and show no
problem). Missing evidence is always "could not be checked", never "fine". Text that reaches a
report goes through the redactor first. Compose-file checks live in compose_rules.py.
"""
import re

import compose_rules
import host_rules
import mount_rules
import model

FINE, WORK, UNCHECKED = "fine", "needs work", "could not be checked"

PORT_IN_USE = re.compile(r"address already in use|port is already allocated|bind: address already in use", re.I)
ENV_MISSING = re.compile(r"\b([A-Z][A-Z0-9_]{2,})[`'\"]? (?i:is not set|is unset|must be set|is required|is missing|not defined)"
                         r"|(?i:(?:environment )?variable)[ `'\"]+([A-Z][A-Z0-9_]{2,})[ `'\"]+(?i:is not set|is unset|is missing|is required|must be set)")
PERMISSION = re.compile(r"permission denied|EACCES|operation not permitted", re.I)
READ_ONLY = re.compile(r"read-only file system|EROFS|cannot create (?:file|directory|temp)", re.I)
DNS = re.compile(r"name or service not known|could not resolve|no such host|temporary failure in name resolution|"
                 r"ENOTFOUND|EAI_AGAIN|unknown host", re.I)
# A banner such as "running at http://localhost:3000" is not a bind address, so "//" before it does not count.
LOOPBACK = re.compile(r"(?:listen|serv|bound|bind|running)\w*[^\n]{0,80}?(?<!//)(?:127\.0\.0\.1|localhost|::1)\b", re.I)
ALL_INTERFACES = re.compile(r"(?:listen|serv|bound|bind|running)\w*[^\n]{0,80}?(?:0\.0\.0\.0|\[::\]|::\s)", re.I)
LISTEN_KEY = re.compile(r"(BIND|LISTEN|ADDR|ADDRESS|INTERFACE)|^(HOST|HOSTNAME|APP_HOST|SERVER_HOST|WEB_HOST)$", re.I)
CLIENT_KEY = re.compile(r"(DB|DATABASE|REDIS|MYSQL|MARIADB|POSTGRES|PG|MONGO|MEMCACHED|SMTP|MAIL|CACHE|QUEUE|BROKER|"
                        r"UPSTREAM|BACKEND)\w*(HOST|ADDR|ADDRESS|SERVER)$", re.I)
LOOPBACK_VALUES = ("127.0.0.1", "localhost", "::1")
LIVE_STATES = ("running", "restarting", "paused")
NO_SPACE = re.compile(r"no space left on device", re.I)
EXEC_FORMAT = re.compile(r"exec format error", re.I)
EXIT_TEXT = {1: "the app stopped with an error of its own",
             2: "bad command arguments or shell syntax",
             126: "the command exists but is not executable",
             127: "the command was not found (wrong entrypoint or path inside the image)",
             137: "killed with SIGKILL (out of memory, or stopped by force)",
             139: "segmentation fault inside the app",
             143: "stopped by SIGTERM"}
ARCH_ALIASES = {"x86_64": "amd64", "aarch64": "arm64"}
RESTARTING = ("always", "unless-stopped")


def _f(status, check, subject, evidence="", cause="", fix=""):
    return {"status": status, "check": check, "subject": subject,
            "evidence": evidence, "cause": cause, "fix": fix}


def _arch(name):
    name = (name or "").lower().split("/")[-1]
    return ARCH_ALIASES.get(name, name)


def _match(pattern, text):
    return pattern.search(text or "")


def _excerpt(R, text, pattern):
    """The whole log line holding the match, redacted before it is cut, so no secret is split."""
    m = pattern.search(text or "")
    if not m:
        return ""
    start = text.rfind("\n", 0, m.start()) + 1
    end = text.find("\n", m.end())
    return R.short(text[start:len(text) if end < 0 else end], 180)


def _listen_key(name):
    return bool(LISTEN_KEY.search(name)) and not CLIENT_KEY.search(name)


def check_all(model_data, R, defined_names):
    """Returns a list of findings. `defined_names` is the set of variable names that are set on the host."""
    out = []
    containers = model_data.get("containers") or []
    compose = model_data.get("compose")
    if compose and compose.get("error"):
        out.append(_f(UNCHECKED, "compose file", compose.get("source", "compose"),
                      R.short(compose["error"]), "the compose reader stopped; nothing from it was checked",
                      "Save `docker compose config --format json` output and pass that instead."))
    services = (compose or {}).get("services") or {}
    out += _ports_clash(containers, services, R, defined_names)
    out += host_rules.disk(model_data, R)
    for c in containers:
        out += _container(c, model_data, R)
    out += mount_rules.check(containers, services, model_data, R)
    if compose and not compose.get("error"):
        out += compose_rules.network(services, R)
        out += compose_rules.env(compose, R, defined_names)
        out += compose_rules.skipped(compose, R)
    if not containers:
        out.append(_f(UNCHECKED, "live state", "containers",
                      "no container data was given or read",
                      "", "Pass `docker inspect` output, or run with --live."))
    return out


def _ports_clash(containers, services, R, defined):
    entries, out, seen = [], [], set()
    if containers:
        for c in containers:
            for p in c["ports"]:
                if p["host_port"]:
                    state = "live" if c["status"] in LIVE_STATES else "new" if c["status"] == "created" else "idle"
                    entries.append((p, c["name"], state))
    else:
        for name, svc in services.items():
            for p in svc["ports"]:
                if not p["host_port"]:
                    continue
                port = model.resolve_port(p["host_port"], defined)
                if port is None:
                    out.append(_f(UNCHECKED, "port clash", name, "host port %s depends on a variable whose value is not read" % p["host_port"],
                                  "", "Compare the port by hand, or pass `docker compose config --format json` output."))
                else:
                    entries.append((dict(p, host_port=port), name, "live"))
    for i, (a, na, sa) in enumerate(entries):
        for b, nb, sb in entries[i + 1:]:
            if na == nb or a["host_port"] != b["host_port"] or a["proto"] != b["proto"]:
                continue
            ia, ib = a["host_ip"], b["host_ip"]
            wild = {"", "0.0.0.0", "::"}
            if not (ia == ib or ia in wild or ib in wild):
                continue
            key = (a["host_port"], a["proto"], tuple(sorted((na, nb))))
            if key in seen:
                continue
            seen.add(key)
            subject = "%s and %s" % (na, nb)
            # Both would try to hold the port (running or created, never started): needs work.
            if sa != "idle" and sb != "idle":
                out.append(_f(WORK, "port clash", subject, "host port %s/%s is published by both" % (a["host_port"], a["proto"]),
                              "two things try to use the same host port; the second one cannot start",
                              "Give one of them another host port, for example 8081:80, and restart it."))
            else:
                idle = na if sa == "idle" else nb
                out.append(_f(UNCHECKED, "port clash", subject,
                              "host port %s/%s is also published by %s, which is not running" % (a["host_port"], a["proto"], idle),
                              "it only matters if both are started",
                              "Before starting both, remove the stopped one or give it another host port."))
    if not out and not any(_port_busy(c) for c in containers):
        out.append(_f(FINE, "port clash", "all", "no two published host ports overlap in the data"))
    return out


def _port_busy(c):
    """True when the engine or the logs say a host port was already taken (never 'fine' then)."""
    return bool(_match(PORT_IN_USE, c.get("error")) or _match(PORT_IN_USE, c.get("logs")))


def _start_trouble(c, logs, R):
    """Why a container did not start: the engine's State.Error, or a port clash in the logs."""
    error = c.get("error") or ""
    if _match(PORT_IN_USE, error) or (logs is not None and _match(PORT_IN_USE, logs)):
        text = error if _match(PORT_IN_USE, error) else logs
        pattern = PORT_IN_USE
        return _f(WORK, "port clash", c["name"], _excerpt(R, text, pattern),
                  "another program already uses a host port this container publishes",
                  "Stop the other program, or give this container another host port, for example 8081:80.")
    if error:
        return _f(WORK, "start error", c["name"], R.short(error),
                  "the engine could not start the container", "Read the error text, fix its cause, then start it again.")
    return None


def _container(c, model_data, R):
    out, name, logs = [], c["name"], c.get("logs")
    running = c["status"] == "running"
    mode = c.get("network_mode") or ""

    # Environment values that are missing (logs say so; names only)
    if logs is not None and _match(ENV_MISSING, logs):
        names = sorted({a or b for a, b in ENV_MISSING.findall(logs)} - {""})
        out.append(_f(WORK, "environment values", name,
                      "the log names: " + (", ".join(names) or "a variable") + " (values not shown)",
                      "a value the app needs is not set, so it refuses to start",
                      "Set the variable in the compose file or .env file (names only are shown here) and recreate the container."))
    elif logs is not None:
        out.append(_f(FINE, "environment values", name, "no missing-value message in the logs"))
    else:
        out.append(_f(UNCHECKED, "environment values", name, "no log lines were read (the log is empty, or logging is off); compose variables are checked separately"))

    # Why it did not start: engine error or port clash
    trouble = _start_trouble(c, logs, R)
    if trouble:
        out.append(trouble)

    # Volume permissions and SELinux labels
    binds = [m for m in c["mounts"] if m["type"] == "bind"]
    if logs is not None and _match(READ_ONLY, logs) and not _match(PERMISSION, logs):
        out.append(_f(WORK, "volume permissions", name, _excerpt(R, logs, READ_ONLY),
                      "the app writes to a read-only place: a mount marked :ro, or a read-only file system",
                      "If the app must write there, remove :ro from that volume or point the app at a writable folder, then restart."))
    elif logs is not None and _match(PERMISSION, logs):
        cause = "a bind-mounted folder is owned by another user, or SELinux blocks it"
        if binds and not any(m["mode"] and set(m["mode"].split(",")) & {"z", "Z"} for m in binds):
            if model_data.get("selinux") == "Enforcing":
                cause += " (SELinux is enforcing and the mounts have no :z or :Z label)"
        if c.get("user") and str(c["user"]).isdigit() and binds:
            cause += "; in rootless mode the container user maps to a different host ID"
        out.append(_f(WORK, "volume permissions", name, _excerpt(R, logs, PERMISSION), cause,
                      "Check the owner of each host folder against the container user (`ls -ln`), fix it, "
                      "or add :Z (private) or :z (shared) to the volume on SELinux hosts."))
    elif logs is not None:
        out.append(_f(FINE, "volume permissions", name, "no permission errors in the logs"))
    else:
        out.append(_f(UNCHECKED, "volume permissions", name, "no log lines were read (the log is empty, or logging is off)"))

    # Health checks
    health = c.get("health") or ""
    if health == "unhealthy":
        out.append(_f(WORK, "health check", name, R.short(c.get("health_output") or "no output recorded"),
                      "the health check command keeps failing", "Run the health command by hand in the container's context and fix what it reports."))
    elif health == "healthy":
        out.append(_f(FINE, "health check", name, "reported healthy"))
    else:
        why = "still starting" if health == "starting" else "no health check is defined"
        out.append(_f(UNCHECKED, "health check", name, why))

    # DNS and network names
    if logs is not None and _match(DNS, logs):
        out.append(_f(WORK, "DNS and network names", name, _excerpt(R, logs, DNS),
                      "the app cannot find another host by name, often because it is not on the same network",
                      "Put both containers on one network and use the service name; check the name spelling."))
    elif logs is not None:
        out.append(_f(FINE, "DNS and network names", name, "no name-resolution errors in the logs"))
    else:
        out.append(_f(UNCHECKED, "DNS and network names", name, "no log lines were read (the log is empty, or logging is off)"))

    # A client address set to localhost (a different fault from a listen address)
    targets = sorted(k for k, v in c["env"].items() if CLIENT_KEY.search(k) and str(v).lower() in LOOPBACK_VALUES)
    if targets:
        out.append(_f(WORK, "connection target", name, "variables set to localhost: " + ", ".join(targets) + " (values not shown)",
                      "inside a container, localhost is the container itself, not the other service",
                      "Use the other service's name (for example db) on a shared network."))

    # Listening address inside the container
    if mode == "host":
        out.append(_f(UNCHECKED, "listen address", name,
                      "uses the host network, so its ports are open on the host itself; there is no port mapping to check",
                      "", "Check the app's listen address on the host, by hand."))
    elif mode.startswith(("service:", "container:")):
        out.append(_f(UNCHECKED, "listen address", name,
                      "shares the network of %s; its published ports belong to that container" % mode.split(":", 1)[1],
                      "", "Check that container's ports."))
    elif c["ports"] and running:
        loop_keys = sorted(k for k, v in c["env"].items() if _listen_key(k) and str(v).lower() in LOOPBACK_VALUES)
        if logs is not None and _match(ALL_INTERFACES, logs):
            out.append(_f(FINE, "listen address", name, "logs show the app listening on all interfaces"))
        elif logs is not None and _match(LOOPBACK, logs):
            out.append(_f(WORK, "listen address", name, _excerpt(R, logs, LOOPBACK),
                          "the app listens only on 127.0.0.1 inside the container, so published ports cannot reach it",
                          "Make the app listen on 0.0.0.0 (its bind setting or env value), then restart."))
        elif loop_keys:
            out.append(_f(WORK, "listen address", name, "variables set to loopback: " + ", ".join(loop_keys) + " (values not shown)",
                          "the app is told to listen on loopback only",
                          "Set that variable to 0.0.0.0 and restart."))
        else:
            port = next((p["host_port"] for p in c["ports"] if p["host_port"]), "PORT")
            out.append(_f(UNCHECKED, "listen address", name,
                          "published ports exist but the listen address was not seen; checking it needs a command inside the container, which this skill never runs",
                          "",
                          "From the host, request the published port (for example `curl -sI http://127.0.0.1:%s/`). "
                          "No answer while the container runs points to a listener bound to 127.0.0.1; then set the app's bind address to 0.0.0.0." % port))
    elif c["ports"]:
        out.append(_f(UNCHECKED, "listen address", name, "container is not running, so its listen address is not known"))
    else:
        ld = sorted(k for k, v in c["env"].items() if _listen_key(k) and str(v).lower() in LOOPBACK_VALUES)
        loop = logs is not None and _match(LOOPBACK, logs) and not _match(ALL_INTERFACES, logs)
        if loop or ld:
            ev = _excerpt(R, logs, LOOPBACK) if loop else "variables set to loopback: " + ", ".join(ld)
            out.append(_f(WORK, "listen address", name, ev, "other containers cannot reach it", "bind to 0.0.0.0, then restart"))
        else:
            out.append(_f(FINE, "listen address", name, "no published ports; no loopback listener seen"))

    # Restarts, exit codes, out-of-memory
    code = c.get("exit_code")
    if c["status"] == "restarting" or c["restart_count"] >= 3:
        cause = "the container restarts again and again"
        if isinstance(code, int) and code in EXIT_TEXT:
            cause += "; last exit %d: %s" % (code, EXIT_TEXT[code])
        if c["oom_killed"]:
            cause += "; the kernel killed it for using too much memory"
        out.append(_f(WORK, "restart loop", name, "restarts: %d, status: %s, last exit code: %s" % (c["restart_count"], c["status"], code),
                      cause, "Fix the exit reason from the logs first; then raise the memory limit or fix the command."))
    elif c["oom_killed"]:
        out.append(_f(WORK, "memory", name, "killed for using too much memory (limit %s bytes)" % (c["memory_limit"] or "none"),
                      "the app needs more memory than its limit allows", "Raise the memory limit or reduce the app's use."))
    elif c["status"] == "exited" and isinstance(code, int) and code != 0:
        out.append(_f(WORK, "exit code", name, "exit code %d" % code,
                      EXIT_TEXT.get(code, "the app stopped with an error"),
                      "Read the logs from the last run and fix the reported error before you restart."))
    elif c["status"] == "exited" and c["restart_policy"] in RESTARTING:
        out.append(_f(WORK, "exit code", name, "stopped, but its restart policy is %s" % c["restart_policy"],
                      "it exited and was not restarted", "Start it again and read why it stopped."))
    elif running and c["restart_count"] == 0:
        out.append(_f(FINE, "restarts", name, "running, no restarts counted"))
    else:
        out.append(_f(UNCHECKED, "restarts", name, "status %s, restarts %d" % (c["status"] or "unknown", c["restart_count"])))

    # Disk full messages in the logs
    if logs is not None and _match(NO_SPACE, logs):
        out.append(_f(WORK, "disk full", name, _excerpt(R, logs, NO_SPACE),
                      "the disk or inodes are full", "See the disk-space finding above, and free space."))

    # CPU type of the image
    host = model_data.get("host_arch")
    if logs is not None and _match(EXEC_FORMAT, logs):
        out.append(_f(WORK, "CPU type", name, _excerpt(R, logs, EXEC_FORMAT),
                      "the image was built for another CPU type than this host",
                      "Use an image tag for this CPU, or set `platform:` in the compose file to match the host."))
    elif not c.get("arch") or not host:
        out.append(_f(UNCHECKED, "CPU type", name, "image or host CPU type not read; no log line for this container said otherwise",
                      "", "Pass `image inspect` output with --inspect, and --host-arch from `uname -m`."))
    elif _arch(c["arch"]) == _arch(host):
        out.append(_f(FINE, "CPU type", name, "image and host are both %s" % _arch(host)))
    else:
        out.append(_f(WORK, "CPU type", name, "image %s, host %s" % (_arch(c["arch"]), _arch(host)),
                      "the image cannot run on this CPU type",
                      "Use an image for this CPU, or an emulation setup, or a different tag."))
    return out
