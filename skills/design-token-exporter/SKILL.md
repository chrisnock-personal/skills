---
name: design-token-exporter
description: Reads the colours, fonts and spacing already used in a project's CSS, SCSS or Less files and exports them as CSS variables, a Tailwind v4 theme or JSON design tokens. Keeps existing variable names, counts use and points out nearly identical colours so they can be merged. Read-only and offline.
license: MIT
compatibility: Python 3.9+ (standard library only). No network.
---

# Design token exporter

```
python3 scripts/tokens.py src/ --format css|tailwind|json [--min-uses 3] > tokens.css
```

1. Run on the source styles, not built files.
2. Show the "Nearly the same" pairs and ask before merging any. The script merges none.
3. Offer clearer names for numbered tokens; do not rename existing ones without a yes.
4. Do not edit the project's styles unless asked.

It reads style sheets only: not CSS-in-JS, utility classes in markup or design-tool files. It does not evaluate Sass or Less maths, maps or mixins.
