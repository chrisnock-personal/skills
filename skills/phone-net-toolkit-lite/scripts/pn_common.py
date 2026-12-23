"""Shared by the toolkit tools: masking, safe reading and writing. Sources are never changed."""
import ipaddress
import os
import re
import sys

MAX_INPUT = 20 * 1024 * 1024
# A phone number of 4 or more digits, also when written with spaces, dots, dashes, slashes or brackets.
NUMBER = re.compile(r"(?<![A-Za-z0-9.])\+?\(?\d(?:[ .()/-]{0,3}\d){3,}(?![A-Za-z0-9]|\.\d)")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d]|\.\d)")
_IPV6 = re.compile(r"(?<![0-9A-Za-z_.])[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*(?![0-9A-Za-z_])")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_INPUT:
            fail("%s is larger than 20 MB; split it first" % path)
        with open(path, errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        fail("cannot read %s: %s" % (path, exc.strerror))


def fail(message):
    sys.stderr.write("error: %s\n" % message)
    raise SystemExit(2)


def emit(text, out=None):
    """Print, or write a new file. An existing file is never overwritten."""
    if not out:
        sys.stdout.write(text)
        return
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        fail("%s already exists; choose a new name" % out)
    except OSError as exc:
        fail("cannot write %s: %s" % (out, exc.strerror))
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    print("written: %s" % out)


def mask_number(value):
    """Keep the last two digits of anything that looks like a phone number."""
    digits = re.sub(r"\D", "", value)
    return "***" + digits[-2:] if len(digits) >= 4 else value


def _address(match):
    text = match.group(0)
    core = text.rstrip(".")
    if core.endswith(":") and not core.endswith("::"):
        core = core[:-1]
    try:
        ipaddress.ip_address(core)
    except ValueError:
        return text
    return "[address]" + text[len(core):]


def mask_text(text):
    """For free text copied from an input: hide addresses, e-mail addresses and numbers."""
    text = _IPV6.sub(_address, text)
    text = _IPV4.sub(_address, text)
    text = _EMAIL.sub("[email]", text)
    return NUMBER.sub(lambda m: mask_number(m.group(0)), text)
