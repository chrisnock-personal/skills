"""Removes secrets from anything that leaves this tool: stdout, JSON, saved files, error text.

Two layers: environment values whose names look secret (and URL passwords), of length 4 or more,
are replaced wherever they appear, and known patterns (passwords in URLs, key=value pairs, bearer tokens,
password-style command-line flags) are replaced even when no value was seen. Names of variables
are kept; their values never are.
"""
import re

MARK = "[hidden]"
MIN_VALUE = 4
_SECRET_WORD = r"(?:pass(?:word|wd)?|passwd|pwd|secret|token|key|auth|credential|cred|login|cookie|dsn|session|private)"
URL_CREDS = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://)([^/\s@]*)@")
BEARER = re.compile(r"(?i)\b(bearer|basic|token)(\s+)[A-Za-z0-9._~+/=:-]{6,}")
KEY_VALUE = re.compile(r"(?i)([A-Za-z0-9_.\-]*" + _SECRET_WORD + r"[A-Za-z0-9_.\-]*)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)")
FLAG = re.compile(r"(?i)(--?[A-Za-z0-9_\-]*" + _SECRET_WORD + r"[A-Za-z0-9_\-]*)(=|\s+)([^\s\"']+)")
NAME_LOOKS_SECRET = re.compile(r"(?i)" + _SECRET_WORD)
# Whole words in a name (split at _ - . or spaces): DB_PW, SALT, ADMIN_PIN. "SPINNER" does not match "PIN".
SECRET_PARTS = {"PW", "PWD", "PASS", "PASSWORD", "PASSWD", "PASSPHRASE", "PIN", "SALT", "SECRET", "TOKEN", "KEY",
                "AUTH", "CRED", "CREDS", "CREDENTIAL", "CREDENTIALS", "LOGIN", "COOKIE", "DSN", "SESSION", "PRIVATE"}


def name_looks_secret(name):
    name = str(name or "")
    return bool(NAME_LOOKS_SECRET.search(name)) or any(p in SECRET_PARTS for p in re.split(r"[_\-.\s]+", name.upper()))
JSON_PAIR = re.compile(r"(?i)(\"[A-Za-z0-9_.\-]*" + _SECRET_WORD + r"[A-Za-z0-9_.\-]*\"\s*:\s*)(\"[^\"]*\")")


class Redactor:
    """Create one per run and call learn() with every environment value before printing anything."""

    def __init__(self):
        self.values = set()

    def learn_env(self, name, value):
        """Learns an environment value only when its name looks secret, or it holds URL credentials.
        Ordinary values (ports, true, info, production) stay visible in the report."""
        if name_looks_secret(name) or "://" in str(value or ""):
            return self.learn(value)
        return value

    def learn(self, value):
        if isinstance(value, str) and len(value) >= MIN_VALUE:
            self.values.add(value)
            if "://" in value and "@" in value:
                creds = value.split("://", 1)[1].split("@", 1)[0]
                for part in (creds, creds.partition(":")[2]):
                    if len(part) >= MIN_VALUE:
                        self.values.add(part)
        return value

    def __call__(self, text):
        if text is None:
            return ""
        text = str(text)
        for value in sorted(self.values, key=len, reverse=True):
            text = text.replace(value, MARK)
        text = URL_CREDS.sub(lambda m: m.group(1) + MARK + "@", text)
        text = BEARER.sub(lambda m: m.group(1) + m.group(2) + MARK, text)
        text = JSON_PAIR.sub(lambda m: m.group(1) + "\"" + MARK + "\"", text)
        text = KEY_VALUE.sub(lambda m: m.group(1) + m.group(2) + MARK, text)
        text = FLAG.sub(lambda m: m.group(1) + m.group(2) + MARK, text)
        return text

    def short(self, text, limit=160):
        """A redacted excerpt, one line, cut to a sensible length."""
        one = " ".join(self(text).split())
        return one if len(one) <= limit else one[: limit - 3] + "..."
