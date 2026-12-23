"""Find SIP messages in a text log. Works from the start lines, so it does not depend on one
system's log markers. Reads Asterisk PJSIP logger, FreeSWITCH sofia trace, Cisco CUBE
'debug ccsip messages' and sngrep-style text."""
import re

START = re.compile(r"^\s*(?:(?P<method>INVITE|ACK|BYE|CANCEL|OPTIONS|REGISTER|PRACK|SUBSCRIBE|NOTIFY|"
                   r"PUBLISH|INFO|REFER|MESSAGE|UPDATE) (?P<uri>(?:sips?|tel):\S+) SIP/2\.0|"
                   r"SIP/2\.0 (?P<code>[1-6]\d\d) (?P<reason>.*?))\s*$")
HEADER = re.compile(r"^\s*([A-Za-z][A-Za-z0-9-]*)\s*:\s*(.*?)\s*$")
SDP_LINE = re.compile(r"^\s*([a-z]=.*?)\s*$")
TIME = re.compile(r"\b(\d\d):(\d\d):(\d\d(?:[.,]\d+)?)")
COMPACT = {"i": "call-id", "f": "from", "t": "to", "v": "via", "m": "contact", "l": "content-length",
           "c": "content-type"}


class Message:
    def __init__(self, match, line, time):
        self.method = match.group("method")
        self.uri = match.group("uri")
        self.code = int(match.group("code")) if match.group("code") else None
        self.reason = match.group("reason") or ""
        self.line = line
        self.time = time  # seconds since midnight, or None
        self.headers = {}
        self.body = []

    def header(self, name):
        return self.headers.get(name, [""])[0]

    @property
    def call_id(self):
        return self.header("call-id")

    @property
    def cseq(self):
        parts = self.header("cseq").split()
        return (parts[0], parts[1].upper()) if len(parts) == 2 else ("", self.method or "")

    @property
    def label(self):
        return self.method if self.method else "%d %s" % (self.code, self.reason)

    def user(self, name):
        m = re.search(r"(?:sips?|tel):([^@>;\s]+)@", self.header(name)) or \
            re.search(r"tel:([^>;\s]+)", self.header(name))
        return m.group(1) if m else ""


def parse(text):
    messages = []
    current, in_body, last_time = None, False, None
    for number, line in enumerate(text.splitlines(), 1):
        match = START.match(line)
        if match:
            current, in_body = Message(match, number, last_time), False
            messages.append(current)
            continue
        if current is not None:
            if in_body:
                sdp = SDP_LINE.match(line)
                if sdp:
                    current.body.append(sdp[1])
                    continue
                if not line.strip() and not current.body:
                    continue
            elif not line.strip():
                in_body = True
                continue
            else:
                header = HEADER.match(line)
                if header:
                    name = header[1].lower()
                    current.headers.setdefault(COMPACT.get(name, name), []).append(header[2])
                    continue
            current = None
        found = TIME.search(line)
        if found:
            last_time = int(found[1]) * 3600 + int(found[2]) * 60 + float(found[3].replace(",", "."))
    return [m for m in messages if m.call_id]


def calls(messages):
    """Call-ID -> its messages, in the order first seen."""
    grouped = {}
    for message in messages:
        grouped.setdefault(message.call_id, []).append(message)
    return grouped


def final_status(messages):
    """The outcome of the call: any 2xx to an INVITE means answered (a later re-INVITE being
    refused does not undo that). Otherwise the last final reply to the newest INVITE, so an
    earlier login challenge does not count once the INVITE has been sent again."""
    replies = [m for m in messages if m.code and m.cseq[1] == "INVITE"]
    for reply in replies:
        if 200 <= reply.code < 300:
            return reply.code
    numbers = [int(m.cseq[0]) for m in messages if m.cseq[1] == "INVITE" and m.cseq[0].isdigit()]
    newest = str(max(numbers)) if numbers else ""
    codes = [m.code for m in replies if m.code >= 200 and (not newest or m.cseq[0] == newest)]
    return codes[-1] if codes else None
