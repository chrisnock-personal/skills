"""Compose-file checks: services that refer to each other across networks, and variables the host does not set.

Kept apart from rules.py to keep each script small. Findings come from rules._f, and text goes
through the redactor before it reaches a report.
"""
import re

import rules


def _shared(a, b):
    na, nb = set(a or ["default"]), set(b or ["default"])
    return bool(na & nb)


def network(services, R):
    out = []
    for name, svc in services.items():
        for dep in set(svc["depends_on"]) | {t for t in env_targets(svc, services) if t != name}:
            if dep not in services or dep == name:
                continue
            if not _shared(svc["networks"], services[dep]["networks"]):
                out.append(rules._f(rules.WORK, "DNS and network names", name,
                                    "refers to service %s, which is on no network they share" % dep,
                                    "the two services cannot see each other by name",
                                    "Put both services on one network, or list the same networks on both."))
    if services and not out:
        out.append(rules._f(rules.FINE, "service names", "all", "every service name used by another service is on a shared network"))
    return out


def env_targets(svc, services):
    """Service names used as a host in a value. A name inside a path (/app/data) does not count."""
    found = set()
    for v in svc["env"].values():
        for name in services:
            pattern = r"(?:(?<![\w./-])|(?<=//))%s(?![\w.\-])" % re.escape(name)
            if re.search(pattern, str(v)):
                found.add(name)
    return found


def env(compose, R, defined_names):
    out = []
    missing = {}
    for ref in compose.get("refs") or []:
        if ref["has_default"] or ref["var"] in defined_names:
            continue
        missing.setdefault(ref["service"], set()).add(ref["var"])
    for svc, names in sorted(missing.items()):
        out.append(rules._f(rules.WORK, "environment values", svc,
                            "not set on the host and no default given: " + ", ".join(sorted(names)) + " (values not shown)",
                            "compose substitutes an empty value, or stops, for these (${NAME:?} stops it on purpose)",
                            "Set them in .env or the shell, or give a default such as ${NAME:-value}."))
    if not missing:
        out.append(rules._f(rules.FINE, "compose variables", "all", "every ${NAME} in the compose file has a default or is set on the host"))
    return out


def skipped(compose, R):
    """Compose keys the reader does not read: each one is named, so no service vanishes without a note."""
    out = []
    for item in compose.get("skipped") or []:
        svc = item["service"]
        where = "service %s" % svc if svc else "the top level"
        out.append(rules._f(rules.UNCHECKED, "compose keys", svc or "compose file",
                            "%s has `%s`, which is not read (values it adds, and the services it brings in, are not checked)" % (where, item["key"]),
                            "the reader skips this key, so its effect is missing from the report",
                            "Save `docker compose config --format json` output and pass that with --compose."))
    return out
