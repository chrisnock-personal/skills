"""Compare one SIP message as sent with the same message as received (SIP ALG check).

Verdicts per message:
- "needs work": damage that no honest proxy causes, such as a Content-Length that no longer
  matches the body, or a header that vanished.
- "could not be checked": fields changed (Contact, Via sent-by or branch, SDP c= and m=,
  Call-ID, body). A SIP ALG and a proxy or SBC (back-to-back user agent) make the same
  change, so the capture alone cannot say which one did it.
- "fine": the only differences are the ones RFC 3261 section 16.6 and RFC 3581 describe
  for a normal proxy (an added top Via, received= and rport= on the Via it was given).
"""
import re

COMPACT = {"v": "via", "m": "contact", "l": "content-length", "i": "call-id",
           "f": "from", "t": "to", "k": "supported", "r": "refer-to"}
# Headers a proxy may legitimately remove or rewrite.
MAY_CHANGE = {"record-route", "route", "max-forwards", "supported", "allow", "require"}


def parse(text):
    sep = re.search(r"\r?\n\r?\n", text)
    head, body = (text[:sep.start()], text[sep.end():]) if sep else (text, "")
    lines = head.replace("\r\n", "\n").split("\n")
    start = lines[0].strip()
    headers = []
    for line in lines[1:]:
        if line[:1] in (" ", "\t") and headers:
            headers[-1][1] += " " + line.strip()
            continue
        name, sep, value = line.partition(":")
        if sep:
            key = name.strip().lower()
            headers.append([COMPACT.get(key, key), value.strip()])
    return {"start": start, "headers": headers, "body": body,
            "body_len": len(body.encode("utf-8"))}


def _values(msg, name):
    return [v for n, v in msg["headers"] if n == name]


def _sdp(body):
    addr = port = None
    for line in body.split("\n"):
        line = line.strip()
        if line.startswith("c="):
            addr = line.split()[-1]
        elif line.startswith("m="):
            port = line.split()[1] if len(line.split()) > 1 else None
    return addr, port


def _strip_hop_params(via):
    """Remove received= and rport= that a hop adds (RFC 3261 18.2.1, RFC 3581)."""
    parts = [p for p in via.split(";") if not re.match(r"\s*(received|rport)\b", p)]
    return ";".join(parts).strip()


def match_key(text):
    """Identify one SIP transaction message: Call-ID, CSeq and request method or response code.
    A REGISTER with a login has its own CSeq, so it is never compared with the first REGISTER."""
    msg = parse(text)
    call = _values(msg, "call-id")
    cseq = _values(msg, "cseq")
    first = msg["start"].split()
    kind = ("response " + first[1]) if msg["start"].startswith("SIP/") and len(first) > 1 else (
        first[0] if first else "")
    return (call[0] if call else "", " ".join(cseq[0].split()) if cseq else "", kind)


def pair_messages(near, far):
    """near, far: lists of {"text", "cut"}. Each far message is used at most once.
    Returns (pairs, cut_count); a message cut short by the capture is never compared."""
    pairs, used, cut = [], set(), sum(1 for x in far if x["cut"])
    for c in near:
        if c["cut"]:
            cut += 1
            continue
        key = match_key(c["text"])
        for i, x in enumerate(far):
            if i not in used and not x["cut"] and key[0] and match_key(x["text"]) == key:
                used.add(i)
                pairs.append((c["text"], x["text"]))
                break
    return pairs, cut


def compare(sent_text, recv_text):
    sent, recv = parse(sent_text), parse(recv_text)
    needs, changed, normal = [], [], []

    r_cl = _values(recv, "content-length")
    if r_cl and r_cl[0].isdigit() and int(r_cl[0]) != recv["body_len"]:
        needs.append("Content-Length says %s but the body is %d bytes: a SIP ALG that edits "
                     "the body without fixing the length. Receivers may drop the message."
                     % (r_cl[0], recv["body_len"]))
    if sent["start"] != recv["start"]:
        s_method = sent["start"].split()[0]
        r_method = recv["start"].split()[0]
        (needs if s_method != r_method else changed).append(
            "start line changed: %r -> %r" % (sent["start"], recv["start"]))

    s_via = [_strip_hop_params(v) for v in _values(sent, "via")]
    r_via = [_strip_hop_params(v) for v in _values(recv, "via")]
    if s_via and r_via[-len(s_via):] == s_via:
        added = len(r_via) - len(s_via)
        if added:
            normal.append("%d Via added on top by a hop (normal proxy, RFC 3261 16.6)" % added)
        if _values(sent, "via") != _values(recv, "via")[-len(s_via):]:
            normal.append("received= or rport= added to the original Via (RFC 3261 18.2.1, RFC 3581)")
    elif s_via:
        changed.append("Via sent-by or branch changed")

    s_ct, r_ct = _values(sent, "contact"), _values(recv, "contact")
    if s_ct and r_ct and s_ct != r_ct:
        changed.append("Contact changed: %s -> %s" % (s_ct[0], r_ct[0]))

    s_call, r_call = _values(sent, "call-id"), _values(recv, "call-id")
    if s_call and r_call and s_call != r_call:
        changed.append("Call-ID changed (a back-to-back user agent does this on purpose)")

    s_addr, s_port = _sdp(sent["body"])
    r_addr, r_port = _sdp(recv["body"])
    if (s_addr, s_port) != (r_addr, r_port) and (s_addr or r_addr):
        changed.append("SDP media address/port changed: %s:%s -> %s:%s" % (
            s_addr, s_port, r_addr, r_port))
    if sent["body"] != recv["body"]:
        changed.append("message body changed")

    sent_names = {n for n, _ in sent["headers"]}
    recv_names = {n for n, _ in recv["headers"]}
    gone = sorted(sent_names - recv_names - MAY_CHANGE)
    if gone:
        needs.append("header(s) removed: %s" % ", ".join(gone))
    extra = sorted(recv_names - sent_names - MAY_CHANGE - {"via"})
    if extra:
        changed.append("header(s) added: %s" % ", ".join(extra))

    if needs:
        verdict = "needs work"
    elif changed:
        verdict = "could not be checked"
    else:
        verdict = "fine"
    return {"verdict": verdict, "needs": needs, "changed": changed, "normal": normal,
            "note": ("A SIP ALG, a proxy and an SBC can make these same changes; to tell them "
                     "apart, turn the ALG off and send the same call again, or ask the SBC vendor "
                     "what it rewrites.") if verdict == "could not be checked" else ""}
