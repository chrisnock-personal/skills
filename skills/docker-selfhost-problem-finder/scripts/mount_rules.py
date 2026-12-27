"""Bind-mount checks: SELinux labels (:z or :Z) and what a compose-only run cannot see.

Works on containers when they were read, and on compose services when only the compose file was given.
Findings come from rules._f.
"""
import os

import rules

CONTAINER_LABEL = "container_file_t"  # the SELinux type a folder has once :z or :Z has been applied


def _labelled(m):
    return bool(set((m.get("mode") or "").split(",")) & {"z", "Z"})


def folder_label(path):
    """The SELinux type of a host folder, or None when this computer cannot read it (#30)."""
    if not path or not os.path.isabs(path):
        return None
    try:
        raw = os.getxattr(path, "security.selinux")
    except (OSError, AttributeError):
        return None
    parts = raw.rstrip(b"\0").decode("utf-8", "replace").split(":")
    return parts[2] if len(parts) >= 3 else None


def _unconfined(c):
    """--privileged or label=disable: SELinux labels do not restrict the container (#30)."""
    opts = [o.replace(" ", "").lower() for o in c.get("security_opt") or []]
    return bool(c.get("privileged")) or any(o in ("label=disable", "label:disable") for o in opts)


def check(containers, services, model_data, R):
    out = []
    selinux = model_data.get("selinux")
    if containers:
        units = [(c["name"], c["mounts"], c.get("runtime"), c) for c in containers]
    else:
        units = [(n, svc.get("mounts") or [], None, {}) for n, svc in services.items()]
    for name, mounts, runtime, info in units:
        binds = [m for m in mounts if m.get("type") == "bind"]
        if not binds:
            continue
        bare = [m for m in binds if not _labelled(m)]
        if selinux == "Enforcing" and bare and _unconfined(info):
            out.append(rules._f(rules.FINE, "SELinux labels", name,
                                "run is privileged or has label=disable, so SELinux labels do not restrict it"))
        elif selinux == "Enforcing" and bare and runtime == "podman":
            # Podman's inspect never records :z or :Z, so a labelled mount looks bare. The folder's own
            # label tells them apart: container_file_t means it was labelled; another type is a real gap (#30).
            # Folder labels are read only for containers read live here; saved --inspect data may come from another host.
            live = bool(info.get("read_live"))
            wrong = [m for m in bare if live and (folder_label(m.get("source")) or CONTAINER_LABEL) != CONTAINER_LABEL]
            unknown = [m for m in bare if not live or folder_label(m.get("source")) is None]
            if wrong:
                out.append(rules._f(rules.WORK, "SELinux labels", name,
                                    "%d bind folder(s) are not labelled for containers (%s) and the run has no :z or :Z" % (
                                        len(wrong), ", ".join(m["source"] for m in wrong[:3])),
                                    "SELinux can deny the container access to these host folders",
                                    "Add :Z (private to this container) or :z (shared) to each bind volume, then recreate the container."))
            if unknown:
                out.append(rules._f(rules.UNCHECKED, "SELinux labels", name,
                                    "SELinux is enforcing, but Podman inspect does not record :z/:Z and the folder label cannot be read here"
                                if live else "saved inspect data does not record :z/:Z, and folder labels are not read from saved data",
                                    "a correctly labelled mount looks unlabelled in this data",
                                    "On the host run `ls -Z` on each bind folder (it should show container_file_t), or check the :Z in the run command."))
        elif selinux == "Enforcing" and bare:
            out.append(rules._f(rules.WORK, "SELinux labels", name,
                                "%d bind mount(s) with no :z or :Z label; SELinux is enforcing" % len(bare),
                                "SELinux can deny the container access to these host folders",
                                "Add :Z (private to this container) or :z (shared) to each bind volume, then recreate the container."))
        elif selinux:
            out.append(rules._f(rules.FINE, "SELinux labels", name,
                                "bind mounts checked against SELinux mode %s" % selinux))
        else:
            out.append(rules._f(rules.UNCHECKED, "SELinux labels", name,
                                "SELinux mode not given, so labels were not checked",
                                "", "Pass --selinux (from getenforce), or use --live."))
        if not containers:
            out.append(rules._f(rules.UNCHECKED, "volume permissions", name,
                                "compose-only run: container logs and state were not read, so folder owners and permission errors were not checked",
                                "", "Pass the container logs with --logs NAME=FILE, or run with --live."))
    return out
