---
name: app-store-checklist
description: Checks an App Store and Google Play listing before you submit - field lengths, required fields, screenshot sizes and transparency, Google Play icon and feature graphic, and gaps between the data an app collects and its privacy label. Offline and read-only. Limits are dated; it does not predict store review.
license: MIT
compatibility: Python 3.9+ (standard library only). No network.
---

# App store listing checklist

Write `listing.json` next to the images (leave out a store you do not use):

```json
{"apple": {"name": "Example", "subtitle": "", "description": "...", "keywords": "a,b", "screenshots": {"iphone_6_9": ["i1.png"]},
  "privacy": {"collected": ["email"], "declared": ["email"], "policy_url": "https://example.com/privacy"}},
 "google": {"name": "Example", "short_description": "...", "full_description": "...", "icon": "icon.png",
  "feature_graphic": "feature.png", "screenshots": {"phone": ["a1.png", "a2.png"]}, "privacy": {}}}
```

```
python3 scripts/check_listing.py listing.json
```

1. Fill `collected` by reading the app's code and SDKs and asking the user. Never guess; use the same words in both lists.
2. Report FIX items first, then CHECK items.
3. Say the date the limits were checked. If it is old, compare with [Apple's](https://developer.apple.com/help/app-store-connect/) and [Google's](https://support.google.com/googleplay/android-developer/answer/9866151) help pages first.
