"""Hide secrets always; hide numbers, addresses and names of machines in the shareable report."""
import ipaddress
import re

_QUOTED = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
# A whole private key block, over as many lines as it takes (an unterminated block is hidden to the end of the text).
_PEM_BLOCK = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)")


def hide_key_blocks(text):
    """Call on the whole file before it is split into lines, so a key block is hidden even when each line has a timestamp."""
    return _PEM_BLOCK.sub("[hidden]", text)


_SECRET = [
    (_PEM_BLOCK, "[hidden]"),
    (re.compile(r"(?i)\b((?:proxy-|www-)?auth(?:orization|enticate)\s*:).*"), r"\1 [hidden]"),
    (re.compile(r"(?i)\b((?:set-)?cookie\s*:).*"), r"\1 [hidden]"),
    # AWS access key ids
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[hidden]"),
    # chat and team webhook addresses carry their secret in the path
    (re.compile(r"(?i)((?:hooks\.slack\.com/services/|discord(?:app)?\.com/api/webhooks/))\S+"), r"\1[hidden]"),
    # command lines: mysql -pVALUE and curl -u user:VALUE
    (re.compile(r"(?i)(\bmysql(?:dump|admin)?\b[^\n;|&]*?\s-p)(" + _QUOTED + r"|\S+)"), r"\1[hidden]"),
    # a whole quoted argument: curl -u 'admin:two words'
    (re.compile(r"(?i)(\bcurl\b[^\n;|&]*?\s(?:-u\s*|--user[ =]))([\"'])([^\s:\"']+:)[^\n]*?\2"), r"\1\2\3[hidden]\2"),
    (re.compile(r"(?i)(\bcurl\b[^\n;|&]*?\s(?:-u\s*|--user[ =]))([^\s:]+:)(?!\[hidden\])(" + _QUOTED + r"|\S+)"), r"\1\2[hidden]"),
    # settings named PASS, such as DB_PASS='two words here' (only = : or => count, so "pass the test" is kept)
    (re.compile(r"(?i)\b((?:[\w.-]*[._-])?pass)([\"']?\s*(?:=>|[=:])\s*)(?![\[])(" + _QUOTED + r"|\S+)"), r"\1\2[hidden]"),
    # "pin" counts only as a whole word or a dot/dash/underscore segment, so "ping", "mapping" and "Stopping" are kept.
    (re.compile(r"(?i)\b((?:[\w.-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|psk|community)[\w.-]*"
                r"|(?:[\w.-]*[._-])?pin(?![A-Za-z])))"
                r"([\"']?\s*(?:=>|[=:])\s*|\s+(?:is|was)\s+|\s+)(?![\[])(" + _QUOTED + r"|\S+)"), r"\1\2[hidden]"),
    # the password runs up to the last @ in the address, so p@ss/word@host is hidden whole
    (re.compile(r"(?i)((?:sips?:|://)[^\s/:@]*:)[^\s]+(@)"), r"\1[hidden]\2"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9+/=._-]{8,}"), r"\1 [hidden]"),
    (re.compile(r"(inline:)\S+"), r"\1[hidden]"),
]
_V6 = re.compile(r"(?<![0-9A-Za-z_.])[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*(?![0-9A-Za-z_])")
_MAC = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])"
                  r"|\b[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\b")
_SHARE = [
    (re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)"), "[address]"),
    (re.compile(r"\"[^\"]*\"(?=\s*<)"), '"[name]"'),
    (re.compile(r"(?i)\b(sips?|tel):[^\s<>;,'\"]+"), r"\1:[uri]"),
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*"), "[user@host]"),
    (re.compile(r"(?i)\b(?:[a-z0-9-]+\.)+(?:com|net|org|uk|io|eu|de|pl|fr|nl|ie|us|biz|info|cloud|local|lan|"
                r"internal|home|corp|example)\b"), "[host]"),
]
# 4 or more digits, also written with spaces, dots, dashes or brackets
_NUMBER = re.compile(r"(?<![A-Za-z0-9])\+?\(?\d(?:[ ().-]{0,3}\d){3,}(?![A-Za-z0-9])")


def _v6(match):
    text = match.group(0)
    core = text.rstrip(".")
    if core.endswith(":") and not core.endswith("::"):
        core = core[:-1]
    try:
        ipaddress.IPv6Address(core)
    except ValueError:
        return text
    return "[address]" + text[len(core):]


def mask(text, share=True, hosts=()):
    for pattern, repl in _SECRET:
        text = pattern.sub(repl, text)
    if not share:
        return text
    text = _MAC.sub("[mac]", text)
    text = _V6.sub(_v6, text)
    for pattern, repl in _SHARE:
        text = pattern.sub(repl, text)
    for index, host in enumerate(hosts):
        text = re.sub(r"(?i)(?<![\w-])%s(?![\w-])" % re.escape(host), "machine-%d" % (index + 1), text)
    return _NUMBER.sub(lambda m: "***" + re.sub(r"\D", "", m.group(0))[-2:], text)
