"""A small, strict reader for the YAML used in compose files. Standard library only.

Supported: block mappings and sequences, plain and quoted scalars, comments, `[]`/`{}` and flat
lists of scalars such as `[a, "b"]`. Anything else (anchors, aliases, tags, block scalars like
`|` and `>`, tabs, multi-line flow values, duplicate keys, odd indentation) raises YamlError with
the line number and no line text, so a secret in that line never reaches a report.
"""
import re


class YamlError(Exception):
    def __init__(self, line, why="not supported here"):
        super().__init__("could not read line %d (%s)" % (line, why))
        self.line = line


_KEY = re.compile(r"^(\"[^\"]*\"|'[^']*'|[A-Za-z0-9_.\-/${}]+)\s*:(?:\s+(.*))?$")


def _strip_comment(line):
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def load(text):
    """Parse text into dicts, lists and strings (None for an empty value)."""
    tokens = []
    for number, raw in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
            raise YamlError(number, "tab used for indentation")
        line = _strip_comment(raw).rstrip()
        if not line.strip():
            continue
        if line.strip() == "---" and not tokens:
            continue
        if line.strip() in ("...", "---") or line.startswith("%"):
            raise YamlError(number, "document markers are not supported")
        tokens.append([number, len(line) - len(line.lstrip(" ")), line.strip()])
    if not tokens:
        return None
    value, pos = _block(tokens, 0, tokens[0][1])
    if pos != len(tokens):
        raise YamlError(tokens[pos][0], "bad indentation")
    return value


def _block(tokens, pos, indent):
    number, _, text = tokens[pos]
    if text == "-" or text.startswith("- "):
        return _sequence(tokens, pos, indent)
    if _KEY.match(text):
        return _mapping(tokens, pos, indent)
    return _scalar_line(tokens, pos)


def _scalar_line(tokens, pos):
    number, _, text = tokens[pos]
    return _scalar(text, number), pos + 1


def _sequence(tokens, pos, indent):
    out = []
    while pos < len(tokens) and tokens[pos][1] == indent:
        number, _, text = tokens[pos]
        if not (text == "-" or text.startswith("- ")):
            raise YamlError(number, "expected a list item")
        rest = text[1:].strip()
        if rest == "":
            pos += 1
            if pos < len(tokens) and tokens[pos][1] > indent:
                value, pos = _block(tokens, pos, tokens[pos][1])
            else:
                value = None
        else:
            column = indent + (len(text) - len(text[1:].lstrip(" ")))
            tokens[pos] = [number, column, rest]
            value, pos = _block(tokens, pos, column)
        out.append(value)
    return out, pos


def _mapping(tokens, pos, indent):
    out = {}
    while pos < len(tokens) and tokens[pos][1] == indent:
        number, _, text = tokens[pos]
        if text == "-" or text.startswith("- "):
            raise YamlError(number, "list where a mapping was expected")
        match = _KEY.match(text)
        if not match:
            raise YamlError(number, "not a key: value line")
        key = _unquote(match.group(1), number)
        if key in out:
            raise YamlError(number, "duplicate key")
        rest = (match.group(2) or "").strip()
        pos += 1
        if rest:
            value = _inline(rest, number)
        elif pos < len(tokens) and tokens[pos][1] > indent:
            value, pos = _block(tokens, pos, tokens[pos][1])
        else:
            value = None
        out[key] = value
    if pos < len(tokens) and tokens[pos][1] > indent:
        raise YamlError(tokens[pos][0], "bad indentation")
    return out, pos


def _inline(text, number):
    if text[0] in "&*!|>%@`" or text.startswith("<<"):
        raise YamlError(number, "anchors, tags and block scalars are not supported")
    if text.startswith("["):
        if not text.endswith("]"):
            raise YamlError(number, "multi-line list is not supported")
        inner = text[1:-1].strip()
        return [] if not inner else [_scalar(part.strip(), number) for part in _split(inner, number)]
    if text.startswith("{"):
        if text == "{}":
            return {}
        raise YamlError(number, "inline mapping is not supported")
    return _scalar(text, number)


def _split(inner, number):
    parts, cur, quote = [], "", None
    for ch in inner:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur += ch
        elif ch == ",":
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if quote:
        raise YamlError(number, "unclosed quote")
    parts.append(cur)
    return parts


def _unquote(text, number):
    if text[:1] in "\"'":
        return _scalar(text, number)
    return text


def _scalar(text, number):
    if text[:1] in "\"'":
        quote = text[0]
        if len(text) < 2 or text[-1] != quote:
            raise YamlError(number, "unclosed quote")
        body = text[1:-1]
        if quote == "'":
            return body.replace("''", "'")
        if "\\" in body:
            body = re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), body)
        return body
    if text[:1] in "&*!|>%@`[{":
        raise YamlError(number, "not supported here")
    return text
