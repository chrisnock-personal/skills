"""Host-level checks: disk space and inodes from `df` output. Kept apart from rules.py to keep each script small."""
import rules


def disk(model_data, R):
    out = []
    for label, table in (("disk space", model_data.get("disk")), ("inode count", model_data.get("inodes"))):
        if table is None or not table:
            # An empty or unreadable df (for example "Permission denied") lists no filesystem,
            # so "all below 95%" would be a claim about nothing (#33).
            why = "no `df` output was given or read" if table is None else "the `df` output lists no filesystem"
            out.append(rules._f(rules.UNCHECKED, label, "host", why, "",
                          "Run `df -PT` and `df -iPT` as a user who can read every mount, and pass the output with --df or --df-inodes."))
            continue
        full = {m: p for m, p in table.items() if p >= 95}
        if full:
            for m, p in full.items():
                out.append(rules._f(rules.WORK, label, m, "%d%% used" % p,
                              "the disk or inode table is almost full; containers fail to write or start",
                              "Free space or inodes (old images, logs, volumes you no longer use); do not prune blindly."))
        else:
            out.append(rules._f(rules.FINE, label, "host", "all listed filesystems are below 95%"))
    return out
