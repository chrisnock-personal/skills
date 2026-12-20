"""A small reader for the YAML that GitHub Actions workflow files use. Stdlib only.

Supports block mappings and lists, quoted and plain scalars, flow [lists] and {maps},
| and > block text, and comments. Scalars stay strings. Anchors, aliases and tags are refused.
"""
import json
import re


class YamlError(ValueError):
    pass


def _scan(s, ch):
    """Index of the first unquoted `ch` followed (#: preceded) by a space or the line end, else -1."""
    q = None
    for i, c in enumerate(s):
        if q:
            q = None if c == q else q
        elif c in "'\"" and (i == 0 or s[i - 1] in " [{,"):
            q = c
        elif c == ch and ((s[i - 1:i] in ("", " ", "\t")) if ch == "#" else s[i + 1:i + 2] in ("", " ", "\t")):
            return i
    return -1


def _strip_comment(s):
    i = _scan(s, "#")
    return (s if i < 0 else s[:i]).rstrip()


def _split_key(s):
    i = _scan(s, ":")
    return None if i < 0 else (_unquote(s[:i].strip()), s[i + 1:].strip())


def _escaped(s, j, start):
    """True when the quote at s[j] is preceded by an odd number of backslashes."""
    n = 0
    while j - 1 - n >= start and s[j - 1 - n] == "\\":
        n += 1
    return n % 2 == 1


def _unquote(s):
    if s in ("True", "TRUE", "False", "FALSE"):
        return s.lower()
    if len(s) >= 2 and s[0] == s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if len(s) >= 2 and s[0] == s[-1] == '"':
        try:
            return json.loads(s)
        except ValueError:
            return s[1:-1]
    return s


def _flow(s, i, key=False):
    while i < len(s) and s[i] == " ":
        i += 1
    if i >= len(s):
        raise YamlError("bad flow value: " + s)
    c = s[i]
    if c in "'\"":
        j = i + 1
        while True:
            j = s.find(c, j)
            if j < 0:
                raise YamlError("unclosed quote: " + s)
            if c == "'" and s[j + 1:j + 2] == "'":
                j += 2
                continue
            if c == '"' and _escaped(s, j, i + 1):
                j += 1
                continue
            return _unquote(s[i:j + 1]), j + 1
    if c in "[{":
        close, out = ("]", []) if c == "[" else ("}", {})
        i += 1
        while True:
            while i < len(s) and s[i] in " ,":
                i += 1
            if i >= len(s):
                raise YamlError("unclosed " + c + ": " + s)
            if s[i] == close:
                return out, i + 1
            if c == "[":
                v, i = _flow(s, i)
                out.append(v)
                continue
            k, i = _flow(s, i, key=True)
            while i < len(s) and s[i] == " ":
                i += 1
            if s[i:i + 1] != ":":
                raise YamlError("expected ':' in " + s)
            if k in out:
                raise YamlError("duplicate key %r in %s" % (k, s))
            out[k], i = _flow(s, i + 1)
    j = i
    while j < len(s) and s[j] not in ",]}" and not (key and s[j] == ":"):
        j += 1
    return s[i:j].strip(), j


def _is_item(t):
    return t == "-" or t.startswith("- ")


class _Yaml:
    def __init__(self, text):
        # Only leading tabs are expanded: a tab inside a script or a quoted value is content.
        self.raw = [re.sub(r"^\t+", lambda m: "    " * len(m.group()), ln) for ln in text.splitlines()]
        self.i = 0

    def peek(self):
        while self.i < len(self.raw):
            s = _strip_comment(self.raw[self.i])
            if s.strip() and s.strip() not in ("---", "..."):
                return len(s) - len(s.lstrip(" ")), s.strip()
            self.i += 1
        return None

    def block(self, ind):
        p = self.peek()
        if not p or p[0] < ind:
            return None
        return self.seq(p[0]) if _is_item(p[1]) else self.mapping(p[0])

    def seq(self, ind):
        out = []
        while True:
            p = self.peek()
            if not p or p[0] != ind or not _is_item(p[1]):
                return out
            line = self.raw[self.i]
            body = p[1][1:].strip()
            if not body:
                self.i += 1
                out.append(self.block(ind + 1))
            elif _is_item(body) or (body[0] not in "[{" and _split_key(body)):
                col = ind + 1 + len(line[ind + 1:]) - len(line[ind + 1:].lstrip(" "))
                self.raw[self.i] = " " * col + line[col:]
                out.append(self.block(col))
            else:
                self.i += 1
                out.append(self.value(body, ind))

    def mapping(self, ind):
        out = {}
        while True:
            p = self.peek()
            if not p or p[0] < ind or (p[0] == ind and _is_item(p[1])):
                return out
            if p[0] > ind:
                raise YamlError("line %d: unexpected indent" % (self.i + 1))
            kv = _split_key(p[1])
            if kv is None:
                raise YamlError("line %d: expected 'key: value'" % (self.i + 1))
            self.i += 1
            k, v = kv
            if k in out:
                raise YamlError("line %d: duplicate key %r" % (self.i, k))
            if v:
                out[k] = self.value(v, ind)
                continue
            q = self.peek()
            nested = q and (q[0] > ind or (q[0] == ind and _is_item(q[1])))
            out[k] = self.block(q[0]) if nested else None

    def value(self, v, ind):
        if v[0] in "&*!":
            raise YamlError("line %d: YAML anchors, aliases and tags are not supported" % self.i)
        if v[0] not in "|>":
            return _flow(v, 0)[0] if v[0] in "[{" else _unquote(v)
        lines = []
        while self.i < len(self.raw):
            r = self.raw[self.i]
            if r.strip() and len(r) - len(r.lstrip(" ")) <= ind:
                break
            lines.append(r)
            self.i += 1
        while lines and not lines[-1].strip():
            lines.pop()
        n = min([len(x) - len(x.lstrip(" ")) for x in lines if x.strip()] or [0])
        lines = [x[n:] for x in lines]
        text = "\n".join(lines)
        if v[0] == ">":  # fold: single breaks between plain lines become spaces
            text, prev = "", None
            for x in lines:
                if not x.strip():
                    text, prev = text + ("\n\n" if prev == "more" else "\n"), "blank"
                    continue
                more = x[0] == " "
                text += ("" if prev in (None, "blank") else " " if prev == "text" and not more else "\n") + x
                prev = "more" if more else "text"
        return text + ("" if "-" in v else "\n")


def load_yaml(text):
    seen = False  # content seen: a later "---" at column 0 starts a second document
    for ln in text.splitlines():
        if ln.startswith("---") and (ln == "---" or ln[3] in " \t"):
            if seen:
                raise YamlError("more than one YAML document in the file")
            continue
        if _strip_comment(ln).strip() not in ("", "..."):
            seen = True
    y = _Yaml(text)
    try:
        doc = y.block(0)
        if y.peek():
            raise YamlError("line %d: could not parse" % (y.i + 1))
    except RecursionError:
        raise YamlError("the file is nested too deeply")
    return doc
