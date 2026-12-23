"""Bind-mount checks: SELinux labels (:z or :Z) and what a compose-only run cannot see.

Works on containers when they were read, and on compose services when only the compose file was given.
Findings come from rules._f.
"""
import rules


def _labelled(m):
    return bool(set((m.get("mode") or "").split(",")) & {"z", "Z"})


def check(containers, services, model_data, R):
    out = []
    selinux = model_data.get("selinux")
    if containers:
        units = [(c["name"], c["mounts"], c.get("runtime")) for c in containers]
    else:
        units = [(n, svc.get("mounts") or [], None) for n, svc in services.items()]
    for name, mounts, runtime in units:
        binds = [m for m in mounts if m.get("type") == "bind"]
        if not binds:
            continue
        bare = [m for m in binds if not _labelled(m)]
        if selinux == "Enforcing" and bare and runtime == "podman":
            # Podman's inspect never records :z or :Z, so a labelled mount looks bare. Do not call it a fault.
            out.append(rules._f(rules.UNCHECKED, "SELinux labels", name,
                                "SELinux is enforcing, but Podman inspect does not record :z/:Z, so the label cannot be read here",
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
