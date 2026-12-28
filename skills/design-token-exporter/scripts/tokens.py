#!/usr/bin/env python3
"""Collect colours, fonts and spacing from CSS, SCSS or Less and export them as tokens. Read-only."""
import argparse
import collections
import json
import os
import re
import sys

SKIP = {"node_modules", ".git", "dist", "build", "vendor", ".next"}
HEX = r"#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})\b"
FUNC = r"\b(?:rgba?|hsla?|oklch|oklab)\([^()]*\)"
SPACE_PROPS = re.compile(r"^(margin|padding|gap|row-gap|column-gap)(-|$)")


def colour(value):
    """Normalise so that #FFF, #ffffff and rgb(255,255,255) count as one."""
    v = value.lower()
    if v.startswith("#"):
        h = v[1:]
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        return "#" + (h[:6] if h[6:] == "ff" else h)
    m = re.match(r"rgba?\(\s*(\d+)[\s,]+(\d+)[\s,]+(\d+)\s*(?:[,/]\s*1(?:\.0+)?\s*)?\)$", v)
    if m and all(int(x) <= 255 for x in m.groups()):
        return "#%02x%02x%02x" % tuple(int(x) for x in m.groups())
    return re.sub(r"\s+", " ", v)


def scan(paths):
    found = {"color": collections.Counter(), "font": collections.Counter(), "space": collections.Counter()}
    names, files = {}, 0
    for root in paths:
        if os.path.isfile(root):
            walk = [(os.path.dirname(root), [], [os.path.basename(root)])]
        else:
            walk = os.walk(root)
        for folder, dirs, entries in walk:
            dirs[:] = sorted(d for d in dirs if d not in SKIP)
            for name in sorted(entries):
                if not name.endswith((".css", ".scss", ".less")) or ".min." in name:
                    continue
                with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as h:
                    text = re.sub(r"/\*.*?\*/", "", h.read(2000000), flags=re.S)
                text = re.sub(r"(?m)(^|\s)//.*$", "", text)
                files += 1
                for prop, value in re.findall(r"([-$@\w]+)\s*:\s*([^;{}]+)(?=[;}])", text):
                    value = value.replace("!important", "").strip()
                    colours = [colour(c) for c in re.findall("%s|%s" % (HEX, FUNC), value) if "var(" not in c]
                    found["color"].update(colours)
                    if prop.startswith(("--", "$", "@")) and len(colours) == 1 and colour(value) == colours[0]:
                        names.setdefault(colours[0], prop.lstrip("-$@"))
                    if prop == "font-family" and not re.search(r"var\(|\$|inherit|initial|unset", value):
                        found["font"][" ".join(value.split())] += 1
                    if SPACE_PROPS.match(prop) and "(" not in value:
                        found["space"].update(x for x in value.split() if re.match(r"^(\d*\.)?\d+(px|rem|em)$", x) and float(x.rstrip("pxrem")) > 0)
    return found, names, files


def tokens(found, names, min_uses=1):
    out, used = {"color": {}, "font": {}, "space": {}}, set()
    for group, counter in found.items():
        items = [(v, n) for v, n in counter.items() if n >= min_uses or v in names]
        if group == "space":
            items.sort(key=lambda x: (x[0].lstrip("0123456789."), float(re.match(r"[\d.]+", x[0]).group(0))))
        else:
            items.sort(key=lambda x: (-x[1], x[0]))
        for i, (value, _) in enumerate(items, 1):
            base = re.sub(r"[^a-z0-9]+", "-", names.get(value, "").lower()).strip("-") if group == "color" else ""
            base = re.sub(r"^colou?r-", "", base) or str(i)
            key, k = base, 2
            while (group, key) in used:
                key, k = "%s-%d" % (base, k), k + 1
            used.add((group, key))
            out[group][key] = value
    return out


def near(colours):
    """Pairs of six-digit colours so close that they are probably meant to be one."""
    hexes = [c for c in colours if re.match(r"#[0-9a-f]{6}$", c)]
    rgb = {c: [int(c[i:i + 2], 16) for i in (1, 3, 5)] for c in hexes}
    return [(a, b) for i, a in enumerate(hexes) for b in hexes[i + 1:]
            if max(abs(x - y) for x, y in zip(rgb[a], rgb[b])) <= 6]


def export(t, fmt):
    if fmt == "css":
        return ":root {\n" + "".join("  --%s-%s: %s;\n" % (g, k, v) for g in t for k, v in t[g].items()) + "}"
    if fmt == "tailwind":
        names = {"color": "color", "font": "font", "space": "spacing"}
        return "@theme {\n" + "".join("  --%s-%s: %s;\n" % (names[g], k, v) for g in t for k, v in t[g].items()) + "}"
    kinds = {"color": "color", "font": "fontFamily", "space": "dimension"}
    return json.dumps({g: {k: {"$type": kinds[g], "$value": v} for k, v in t[g].items()} for g in t}, indent=2)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("paths", nargs="+")
    p.add_argument("--format", choices=("css", "tailwind", "json"), default="css")
    p.add_argument("--min-uses", type=int, default=1, help="skip rarer unnamed values")
    a = p.parse_args(argv)
    found, names, files = scan(a.paths)
    if not any(found.values()):
        print("No values found in %d style file(s). Nothing exported." % files, file=sys.stderr)
        return 2
    t = tokens(found, names, a.min_uses)
    print(export(t, a.format))
    print("%d file(s); %d colours, %d fonts, %d spacing values." % (files, len(t["color"]), len(t["font"]), len(t["space"])), file=sys.stderr)
    # over every colour found, not only the exported ones: two near colours used once each
    # are the pair --min-uses would otherwise hide
    for x, y in near(sorted(found["color"], key=lambda c: (-found["color"][c], c))):
        print("Nearly the same: %s (%d uses) and %s (%d uses)" % (x, found["color"][x], y, found["color"][y]), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
