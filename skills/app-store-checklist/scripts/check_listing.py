#!/usr/bin/env python3
"""Check App Store and Google Play listing text, images and privacy answers. Offline."""
import argparse
import json
import os
import struct
import sys

CHECKED = "2026-12-23"
FIELDS = {"apple": {"name": 30, "subtitle": 30, "promotional_text": 170, "description": 4000,
                    "keywords": 100, "whats_new": 4000},
          "google": {"name": 30, "short_description": 80, "full_description": 4000}}
REQUIRED = {"apple": ("name", "description", "keywords"), "google": ("name", "short_description", "full_description")}
APPLE_SIZES = {"iphone_6_9": {(1260, 2736), (1290, 2796), (1320, 2868)}, "ipad_13": {(2064, 2752), (2048, 2732)}}


def image_info(path):
    """Return (kind, width, height, has alpha) for PNG or JPEG, else None."""
    with open(path, "rb") as h:
        data = h.read()
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) > 26:
        w, ht = struct.unpack(">II", data[16:24])
        return "png", w, ht, data[25] in (4, 6) or b"tRNS" in data.split(b"IDAT")[0]
    if data[:2] == b"\xff\xd8":
        pos = 2
        while pos + 9 < len(data) and data[pos] == 0xff:
            marker, size = data[pos + 1], struct.unpack(">H", data[pos + 2:pos + 4])[0]
            if 0xc0 <= marker <= 0xcf and marker not in (0xc4, 0xc8, 0xcc):
                ht, w = struct.unpack(">HH", data[pos + 5:pos + 9])
                return "jpeg", w, ht, False
            pos += 2 + size
    return None


def check(listing, root):
    """listing: {"apple": {...}, "google": {...}}. Returns (problems, checks to do by hand)."""
    bad, todo = [], []
    for store in ("apple", "google"):
        d = listing.get(store)
        if d is None:
            continue
        for key in REQUIRED[store]:
            if not str(d.get(key, "")).strip():
                bad.append("%s: %s is missing" % (store, key))
        for key, limit in FIELDS[store].items():
            text = str(d.get(key, ""))
            n = len(text.encode()) if key == "keywords" else len(text)
            if n > limit:
                bad.append("%s: %s is %d, limit %d %s" % (store, key, n, limit, "bytes" if key == "keywords" else "characters"))
        shots = d.get("screenshots", {})

        def images(names, label):
            for name in names:
                path = os.path.join(root, name)
                info = image_info(path) if os.path.isfile(path) else None
                if not info:
                    bad.append("%s: %s %s is missing or not PNG/JPEG" % (store, label, name))
                    continue
                if info[3] and label != "icon":
                    bad.append("%s: %s %s has transparency" % (store, label, name))
                yield name, info, os.path.getsize(path)

        if store == "apple":
            if "iphone_6_9" not in shots:
                todo.append("apple: no large iPhone screenshots listed")
            if "ipad_13" not in shots:
                todo.append("apple: no 13-inch iPad screenshots; required if the app runs on iPad")
            for device, names in shots.items():
                if device not in APPLE_SIZES:
                    todo.append("apple: %s sizes are not checked" % device)
                    continue
                if not 1 <= len(names) <= 10:
                    bad.append("apple: %s needs 1 to 10 screenshots" % device)
                for name, (_, w, h, _a), _s in images(names, "screenshot"):
                    if (min(w, h), max(w, h)) not in APPLE_SIZES[device]:
                        bad.append("apple: %s is %dx%d, not an accepted %s size" % (name, w, h, device))
        else:
            names = shots.get("phone", [])
            if not 2 <= len(names) <= 8:
                bad.append("google: needs 2 to 8 phone screenshots, has %d" % len(names))
            for name, (_, w, h, _a), size in images(names, "screenshot"):
                if min(w, h) < 320 or max(w, h) > 3840:
                    bad.append("google: %s is %dx%d; sides must be 320 to 3840" % (name, w, h))
                if max(w, h) > 2.3 * min(w, h):
                    bad.append("google: %s is too long and narrow (%dx%d)" % (name, w, h))
                elif max(w, h) > 2 * min(w, h):
                    todo.append("google: %s is longer than 2:1; confirm the Console accepts it" % name)
                if size > 8 * 1024 * 1024:
                    bad.append("google: %s is over 8 MB" % name)
            for key, want, kind, limit in (("icon", (512, 512), "png", 1024 * 1024), ("feature_graphic", (1024, 500), None, None)):
                if key not in d:
                    bad.append("google: %s is missing" % key)
                    continue
                for name, (k, w, h, _a), size in images([d[key]], key):
                    if (w, h) != want or (kind and k != kind) or (limit and size > limit):
                        bad.append("google: %s must be %dx%d%s" % (key, want[0], want[1], " PNG up to 1 MB" if kind else ""))
        privacy = d.get("privacy", {})
        collected = set(privacy.get("collected", []))
        declared = set(privacy.get("declared", []))
        if not privacy:
            todo.append("%s: privacy answers not given" % store)
        for item in sorted(collected - declared):
            bad.append("%s: collects %s but the privacy label does not declare it" % (store, item))
        for item in sorted(declared - collected):
            todo.append("%s: declares %s but it is not in the collected list" % (store, item))
        if privacy and not privacy.get("policy_url"):
            bad.append("%s: privacy policy link is missing" % store)
    return bad, todo


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("listing", help="JSON file; image paths are relative to it")
    a = p.parse_args(argv)
    try:
        with open(a.listing, encoding="utf-8") as h:
            listing = json.load(h)
        if not {"apple", "google"} & set(listing):
            raise ValueError("no apple or google section")
        bad, todo = check(listing, os.path.dirname(os.path.abspath(a.listing)))
    except (OSError, ValueError, TypeError, AttributeError, RecursionError) as e:
        # RecursionError: JSON nested too deeply is bad input, not a crash (#37).
        print("Could not read the listing: %s" % (e or e.__class__.__name__))
        return 2
    print("Limits last checked %s. Stores change them." % CHECKED)
    for x in bad:
        print("FIX    " + x)
    for x in todo:
        print("CHECK  " + x)
    print("%d to fix, %d to check by hand. This does not predict store review." % (len(bad), len(todo)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
