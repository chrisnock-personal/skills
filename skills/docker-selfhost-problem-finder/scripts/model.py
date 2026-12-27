"""Turns saved command output and compose files into one plain model for the rules. No network.

The model keeps environment values only so the rules can compare them (for example, is a listen
address set to 127.0.0.1). Nothing here prints a value; the reports only use variable names.
"""
import json
import re

import yaml_subset

_REF = re.compile(r"(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)([^}]*)\}|(?<![$\w])\$([A-Za-z_][A-Za-z0-9_]*)")
_PORT_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}")


class InputError(Exception):
    """Input that cannot be used at all. The message names the file and never includes its content."""


def parse_json(text, what):
    try:
        return json.loads(text)
    except ValueError:
        raise InputError("%s is not JSON" % what)


def _as_list(data):
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return data
    return []


def containers_from_inspect(text, what="inspect output"):
    """Entries from `docker inspect` / `podman inspect` (JSON array, or one object per line)."""
    try:
        data = json.loads(text)
    except ValueError:
        data = []
        for line in text.splitlines():
            if line.strip():
                try:
                    data.append(json.loads(line))
                except ValueError:
                    raise InputError("%s has a line that is not JSON" % what)
    return [container_from_inspect(d) for d in _as_list(data) if isinstance(d, dict) and "State" in d]


def images_from_inspect(text, what="image inspect output"):
    """Map image reference or ID -> architecture, from `image inspect` output."""
    out = {}
    for d in _as_list(parse_json(text, what)):
        if isinstance(d, dict) and d.get("Architecture"):
            for key in [d.get("Id", "")] + list(d.get("RepoTags") or []):
                if key:
                    out[key] = d["Architecture"]
    return out


def _ports(d):
    raw = (d.get("NetworkSettings") or {}).get("Ports") or (d.get("HostConfig") or {}).get("PortBindings") or {}
    out = []
    for port_key, binds in raw.items():
        container_port, _, proto = str(port_key).partition("/")
        for b in binds or []:
            out.append({"host_ip": b.get("HostIp") or "", "host_port": str(b.get("HostPort") or ""),
                        "container_port": container_port, "proto": proto or "tcp"})
    return out


def container_from_inspect(d):
    cfg, st, host = d.get("Config") or {}, d.get("State") or {}, d.get("HostConfig") or {}
    health = st.get("Health") or {}
    logs = health.get("Log") or []
    env = {}
    for item in cfg.get("Env") or []:
        name, _, value = str(item).partition("=")
        env[name] = value
    platform = d.get("Platform") or ""
    arch = d.get("Architecture") or (platform.split("/")[1] if platform.count("/") >= 1 else "")
    return {
        "error": st.get("Error") or "",
        "network_mode": host.get("NetworkMode") or "",
        "name": (d.get("Name") or "").lstrip("/") or d.get("Id", "")[:12],
        "id": d.get("Id", "")[:12],
        "image": cfg.get("Image") or "",
        "status": st.get("Status") or "",
        "exit_code": st.get("ExitCode"),
        "oom_killed": bool(st.get("OOMKilled")),
        "restart_count": int(d.get("RestartCount") or 0),
        "restart_policy": (host.get("RestartPolicy") or {}).get("Name") or "",
        "memory_limit": host.get("Memory") or 0,
        "health": health.get("Status") or "",
        "health_output": (logs[-1].get("Output") if logs and isinstance(logs[-1], dict) else "") or "",
        "ports": _ports(d),
        "env": env,
        "privileged": bool(host.get("Privileged")),
        "security_opt": [str(x) for x in host.get("SecurityOpt") or []],
        "runtime": "podman" if ("OCIRuntime" in d or "ConmonPidFile" in d) else "docker",
        "mounts": [{"type": m.get("Type") or "", "source": m.get("Source") or "",
                    "destination": m.get("Destination") or "", "mode": m.get("Mode") or ""}
                   for m in d.get("Mounts") or [] if isinstance(m, dict)],
        "networks": sorted((d.get("NetworkSettings") or {}).get("Networks") or {}),
        "service": (cfg.get("Labels") or {}).get("com.docker.compose.service", ""),
        "command": " ".join(str(x) for x in (cfg.get("Entrypoint") or []) + (cfg.get("Cmd") or [])),
        "user": cfg.get("User") or "",
        "arch": arch,
        "logs": None,
    }


TOP_KEYS = {"version", "name", "services", "networks", "volumes", "secrets", "configs"}
SKIPPED_SERVICE_KEYS = ("extends", "include", "profiles")  # read by compose, not by this skill


def compose_from_text(text, source="compose file", env_names=None):
    """Compose model from a YAML file or from `docker compose config --format json` output."""
    stripped = text.lstrip()
    if stripped.startswith("{"):
        data = parse_json(text, source)
    else:
        try:
            data = yaml_subset.load(text)
        except yaml_subset.YamlError as e:
            return {"error": str(e), "services": {}, "refs": [], "source": source}
    if not isinstance(data, dict) or not isinstance(data.get("services", {}), dict):
        return {"error": "the file has no services section", "services": {}, "refs": [], "source": source}
    services, refs = {}, []
    skipped = [{"service": None, "key": str(k)} for k in data if k not in TOP_KEYS and not str(k).startswith("x-")]
    for name, svc in (data.get("services") or {}).items():
        skipped += [{"service": name, "key": k} for k in SKIPPED_SERVICE_KEYS if isinstance(svc, dict) and k in svc]
        svc = svc if isinstance(svc, dict) else {}
        services[name] = _service(svc)
        for ref_name, has_default in _refs_in(svc):
            refs.append({"service": name, "var": ref_name, "has_default": has_default})
    return {"error": None, "services": services, "refs": refs, "source": source, "env_names": env_names, "skipped": skipped}


def _refs_in(obj):
    if isinstance(obj, str):
        for m in _REF.finditer(obj):
            if m.group(1):
                yield m.group(1), _has_default(m.group(2))
            else:
                yield m.group(3), False
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _refs_in(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _refs_in(v)


def _has_default(rest):
    """True when Compose does not fail on an unset variable: ${N-x}, ${N:-x}, ${N+x}, ${N:+x}.
    ${N:?msg} and ${N?msg} stop Compose when N is unset, so they are required, not defaulted."""
    rest = rest or ""
    return rest.startswith(("-", "+", ":-", ":+"))


def _split_colons(text):
    """Splits a port string at colons that are outside ${...}, so ${A:-8080}:80 keeps its default."""
    parts, depth, cur = [], 0, ""
    for ch in text:
        depth += (ch == "{") - (ch == "}")
        if ch == ":" and depth <= 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return parts


def resolve_port(value, defined):
    """Host port as digits, or None when it cannot be read: a variable set on the host (its value is
    not read), or a required variable. ${NAME:-8080} with NAME unset resolves to 8080."""
    text = str(value or "")
    if not text or text.isdigit():
        return text
    m = _PORT_VAR.fullmatch(text)
    if not m or m.group(2) is None or m.group(1) in defined:
        return None
    return m.group(2) if m.group(2).isdigit() else None


def _service(svc):
    ports, env, mounts, networks = [], {}, [], []
    for p in svc.get("ports") or []:
        if isinstance(p, dict):
            ports.append({"host_ip": str(p.get("host_ip") or ""), "host_port": str(p.get("published") or ""),
                          "container_port": str(p.get("target") or ""), "proto": p.get("protocol") or "tcp"})
        else:
            ports.append(_short_port(str(p)))
    raw_env = svc.get("environment") or {}
    if isinstance(raw_env, dict):
        env = {str(k): ("" if v is None else str(v)) for k, v in raw_env.items()}
    else:
        for item in raw_env:
            name, _, value = str(item).partition("=")
            env[name] = value
    for v in svc.get("volumes") or []:
        if isinstance(v, dict):
            if v.get("type") == "bind":
                mounts.append({"type": "bind", "source": str(v.get("source") or ""),
                               "destination": str(v.get("target") or ""), "mode": "ro" if v.get("read_only") else ""})
        else:
            parts = str(v).split(":")
            if len(parts) >= 2 and parts[0].startswith(("/", ".", "~")):
                mounts.append({"type": "bind", "source": parts[0], "destination": parts[1],
                               "mode": parts[2] if len(parts) > 2 else ""})
    nets = svc.get("networks") or []
    networks = sorted(nets.keys()) if isinstance(nets, dict) else [str(n) for n in nets]
    deps = svc.get("depends_on") or []
    netmode = str(svc.get("network_mode") or "")
    depends = sorted(deps.keys()) if isinstance(deps, dict) else [str(d) for d in deps]
    return {"image": str(svc.get("image") or ""), "ports": ports, "env": env, "mounts": mounts,
            "networks": networks, "depends_on": depends, "has_healthcheck": bool(svc.get("healthcheck")),
            "user": str(svc.get("user") or ""), "platform": str(svc.get("platform") or ""),
            "command": str(svc.get("command") or ""), "restart": str(svc.get("restart") or ""),
            "network_mode": netmode}


def _short_port(text):
    proto = "tcp"
    if "/" in text:
        text, _, proto = text.partition("/")
    parts = _split_colons(text)
    if len(parts) == 1:
        return {"host_ip": "", "host_port": "", "container_port": parts[0], "proto": proto}
    if len(parts) == 2:
        return {"host_ip": "", "host_port": parts[0], "container_port": parts[1], "proto": proto}
    return {"host_ip": parts[0], "host_port": parts[1], "container_port": parts[2], "proto": proto}


def env_file_names(text):
    """Variable names in a .env file. Values are read and thrown away."""
    names = set()
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            names.add(line.split("=", 1)[0].replace("export ", "").strip())
        elif line and not line.startswith("#"):
            names.add(line)
    return names


def parse_df(text):
    """Rows from `df -PT` and `df -iPT` as {mount: percent}. Plain `df -P` (no type column) also works.

    Read-only squashfs images (snap packages) are skipped by filesystem type, so a full loop-backed data disk is still checked.
    """
    rows = {}
    typed = "Type" in text.splitlines()[0].split() if text.strip() else False
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 6 and cols[-2].endswith("%"):
            if typed and cols[1] == "squashfs":
                continue
            if not typed and cols[0].startswith("/dev/loop"):  # no type column: loop devices are usually snap images
                continue
            rows[cols[-1]] = int(cols[-2].rstrip("%"))
    return rows


def names_from_ps(text):
    """(name, state) pairs from `docker ps --format json` or `podman ps --format json` output."""
    out = []
    for d in _as_list(containers_list(text)):
        if not isinstance(d, dict):
            continue
        names = d.get("Names") or d.get("Name") or ""
        if isinstance(names, list):
            names = names[0] if names else ""
        out.append((str(names).lstrip("/"), str(d.get("State") or "")))
    return out


def containers_list(text):
    try:
        return json.loads(text)
    except ValueError:
        rows = []
        for line in text.splitlines():
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    raise InputError("ps output has a line that is not JSON")
        return rows
