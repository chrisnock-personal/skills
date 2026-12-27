#!/usr/bin/env python3
"""Check the certificates of phone systems, over SIP TLS or HTTPS, or from certificate files.

Read-only, standard library only. Connects only to the hosts it is given, never uses a private key.
Exit code: 0 all fine, 1 something needs work, 2 wrong use, 3 something could not be checked.
"""
import argparse
import hashlib
import json
import re
import socket
import ssl
import sys
import time
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # also found with python3 -I
from certificates import (OUT_OF_DATE, SELF, CannotCheck, chain_findings, clean, date_findings, is_ip, issued,
                          missing_finding, name_finding, read_certificate, read_file, self_signed, strength_findings)

# ---------- connecting ----------


def tls_context(verify=False, ca=None, newest=None):
    context = ssl.create_default_context(cafile=ca) if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
    context.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    context.set_ciphers("DEFAULT:@SECLEVEL=0")  # old phone systems must be readable to be reported on
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    if newest:
        with warnings.catch_warnings():  # Python warns about old TLS; asking for it is the point here
            warnings.simplefilter("ignore", DeprecationWarning)
            context.maximum_version = newest
    return context


def sent_in_clear(stream):
    """The certificates in a TLS 1.2 server's first messages, which are not encrypted."""
    messages, pos = b"", 0
    while pos + 5 <= len(stream) and stream[pos] == 22:
        size = int.from_bytes(stream[pos + 3:pos + 5], "big")
        messages += stream[pos + 5:pos + 5 + size]
        pos += 5 + size
    pos = 0
    while pos + 4 <= len(messages):
        kind, size = messages[pos], int.from_bytes(messages[pos + 1:pos + 4], "big")
        body = messages[pos + 4:pos + 4 + size]
        if kind == 11 and len(body) == size:
            chain, at = [], 3
            while at + 3 <= size:
                length = int.from_bytes(body[at:at + 3], "big")
                chain.append(body[at + 3:at + 3 + length])
                at += 3 + length
            return chain
        pos += 4 + size
    return []


def talk(where, server_name, context, timeout, ask=None):
    """One TLS handshake. Returns chain (DER list), version, error and the reply to ask, if any."""
    deadline = time.monotonic() + timeout
    result = {"chain": [], "version": None, "error": None, "reply": None}
    arrived, incoming, outgoing = b"", ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=server_name)

    def step(action):
        nonlocal arrived
        while True:
            try:
                value = action()
                done = True
            except ssl.SSLWantReadError:
                value, done = None, False
            finally:
                waiting = outgoing.read()
                if waiting:
                    sock.sendall(waiting)
            if done:
                return value
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout()
            sock.settimeout(left)
            data = sock.recv(16384)
            if not data:
                raise ConnectionResetError("closed")
            if len(arrived) < 200000:
                arrived += data
            incoming.write(data)

    try:
        with socket.create_connection(where, timeout=timeout) as sock:
            try:
                step(tls.do_handshake)
                result["version"] = tls.version()
                result["chain"] = whole_chain(tls)
                if ask:
                    tls.write(ask(sock.getsockname(), tls.version()))
                    result["reply"] = step(lambda: tls.read(4096))
            except (ssl.SSLError, OSError) as exc:
                result["error"] = exc
    except socket.gaierror:
        raise CannotCheck("the name %s is not known in DNS" % where[0])
    except socket.timeout:
        raise CannotCheck("no answer from %s port %s" % where)
    except OSError as exc:
        raise CannotCheck("no connection to %s port %s: %s" % (where[0], where[1], exc.strerror or "refused"))
    result["chain"] = result["chain"] or sent_in_clear(arrived)
    return result


def whole_chain(tls):
    """Every certificate the server sent, if this Python can say. Else empty, and the TLS 1.2 messages are read."""
    source = tls if hasattr(tls, "get_unverified_chain") else getattr(tls, "_sslobj", None)
    try:
        chain = source.get_unverified_chain() or []
    except AttributeError:  # Python 3.9
        return []
    return [c if isinstance(c, bytes) else ssl.PEM_cert_to_DER_cert(c.public_bytes()) for c in chain]


def sip_options(host):
    """One SIP OPTIONS request: "are you there". It starts no call."""
    def build(local, _):
        address = "[%s]" % local[0] if ":" in local[0] else local[0]
        target = "[%s]" % host if ":" in host else host
        tag = hashlib.sha256(repr((time.time(), local)).encode()).hexdigest()
        return ("OPTIONS sip:%s;transport=tls SIP/2.0\r\nVia: SIP/2.0/TLS %s:%d;branch=z9hG4bK%s;rport\r\nMax-Forwards: 70\r\n"
                "From: <sip:check@invalid>;tag=%s\r\nTo: <sip:%s>\r\nCall-ID: %s\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
                % (target, address, local[1], tag[:16], tag[16:24], target, tag[24:48])).encode()
    return build


# ---------- checking ----------


def check_host(target, options, now):
    """Findings for one live service."""
    host, port, sip = target
    where, names = (options.connect or host, port), options.name or [host]
    server_name = next((n for n in names if not is_ip(n)), None)
    first = talk(where, server_name, tls_context(), options.timeout)
    if not first["chain"]:  # Python 3.9, or a server that ends the talk early: TLS 1.2 shows its certificates
        early, first = first, talk(where, server_name, tls_context(newest=ssl.TLSVersion.TLSv1_2), options.timeout)
        first["version"] = early["version"] or first["version"]
    if not first["chain"]:
        raise CannotCheck("port %d answers, but no certificate could be read. It may not use TLS" % port)
    chain = [read_certificate(der) for der in first["chain"]]
    leaf, found = chain[0], []
    if first["error"]:
        found.append(("unknown", "The certificate was read, but the connection was then refused. The server may ask callers for a certificate of their own (mutual TLS)."))
    found += date_findings(leaf, now, options.warn_days, options.fail_days)
    found += [name_finding(leaf, name, sip) for name in names]
    links, top = chain_findings(chain, now, options.warn_days, options.fail_days, sip)
    found += links

    # A second handshake lets OpenSSL check the signatures against the known authorities.
    try:
        second = talk(where, server_name, tls_context(True, options.ca), options.timeout)
    except CannotCheck as exc:  # what was found so far must not be lost
        second = {"error": exc, "chain": []}
    check, code = second["error"], getattr(second["error"], "verify_code", None)
    # OpenSSL judges the certificate before it answers the server, so a refusal sent by the server comes after a good verdict.
    refused = second["chain"] and "ALERT" in (getattr(check, "reason", None) or "")
    if code is None and (check is None or refused):
        found.append(("ok", "Signed by an authority this computer knows, and the chain is complete." if not options.ca else "Signed by the authority in the --ca file."))
    elif code is None:
        found.append(("unknown", "Who signed it could not be checked: the second connection failed."))
    elif code in OUT_OF_DATE:
        if not any(level == "fail" for level, _ in found):
            found.append(("fail", "A certificate in the chain is out of date."))
    elif self_signed(leaf):
        found.append(("warn", SELF))
    elif self_signed(top):
        found.append(("warn", "Signed by %s, a private authority. Its certificate must be on every phone." % top["subject"]))
    elif code in (2, 20, 21):
        found.append(missing_finding(top, "server's certificate file", options.ca))
    else:
        found.append(("fail", "The chain is not accepted: %s." % clean(getattr(check, "verify_message", "unknown reason").encode())))
    found += strength_findings(leaf, sip)

    if options.expect:
        same = leaf["sha256"] == options.expect["sha256"]
        found.append(("ok", "The service uses the certificate in the --expect file.") if same else
                     ("fail", "The service uses another certificate than the --expect file (%s, ends %s). It may need a reload or restart after a renewal."
                      % (options.expect["subject"], time.strftime("%Y-%m-%d", time.gmtime(options.expect["ends"])))))
    for wanted, extra in ((not options.quick, phone_findings), (options.options, sip_findings)):
        if wanted:
            try:
                found += extra(where, server_name, leaf, sip, host, options)
            except CannotCheck as exc:
                found.append(("unknown", "A further check could not be done: %s." % exc))
    return found, leaf, first["version"]


def phone_findings(where, server_name, leaf, sip, host, options):
    found = []
    if server_name:  # many phones do not say which name they want
        newest = None if sys.version_info >= (3, 10) else ssl.TLSVersion.TLSv1_2  # what this Python can read
        other = talk(where, None, tls_context(newest=newest), options.timeout)
        if not other["chain"]:
            found.append(("unknown", "A phone that does not say which name it wants (no SNI) got no certificate in this check. Such phones may be refused."))
        elif read_certificate(other["chain"][0])["sha256"] != leaf["sha256"]:
            found.append(("warn", "A phone that does not say which name it wants (no SNI) gets another certificate: %s." % read_certificate(other["chain"][0])["subject"]))
    old = talk(where, server_name, tls_context(newest=ssl.TLSVersion.TLSv1_1), options.timeout)
    if old["version"]:
        found.append(("warn", "The server still accepts %s, which is out of date. Before you switch it off, check that no old phone needs it." % old["version"]))
    return found


def sip_findings(where, server_name, leaf, sip, host, options):
    if not sip:
        return [("info", "No SIP request was sent, because this is an HTTPS address.")]
    asked = talk(where, server_name, tls_context(), options.timeout, sip_options(host))
    line = clean((asked["reply"] or b"").split(b"\r\n")[0])
    if line.startswith("SIP/2.0 "):
        return [("ok", "It answers SIP: %s." % line)]
    if asked["error"] and not isinstance(asked["error"], socket.timeout):
        return [("unknown", "SIP could not be tested: the server ended the connection without an answer. It may ask callers for a certificate of their own (mutual TLS), or not accept this request.")]
    return [("warn", "It gave no SIP answer to an OPTIONS request. Some systems ignore those on purpose.")]


def known_roots(ca):
    """The authorities to compare a file with: those in the --ca file, else the ones this computer knows."""
    if ca:
        return read_file(ca)[0]
    context = ssl.create_default_context()
    roots = []
    for der in context.get_ca_certs(binary_form=True):
        try:
            roots.append(read_certificate(der))
        except CannotCheck:
            pass
    return roots


def check_file(path, options, now):
    """Findings for one certificate file. Nothing is sent."""
    chain, notes = read_file(path)
    leaf = next((c for c in chain if not c["ca"]), chain[0])
    chain = [leaf] + [c for c in chain if c is not leaf]
    found = [("info", note) for note in notes]
    found += date_findings(leaf, now, options.warn_days, options.fail_days)
    found += [name_finding(leaf, name, not options.web) for name in options.name or []]
    if not options.name:
        found.append(("unknown", "The name was not checked. Give the name the phones use with --name."))
    links, top = chain_findings(chain, now, options.warn_days, options.fail_days, not options.web)
    found += links
    root = next((r for r in known_roots(options.ca) if r["sha256"] == top["sha256"] or issued(r, top)), None)
    if root:
        # A known authority (for example the --ca file) is date-checked as well: an expired one is a fail (#32).
        found += [f for f in date_findings(root, now, options.warn_days, options.fail_days, "The authority %s" % root["subject"]) if f[0] != "ok"]
        found.append(("ok", "The chain leads to %s, an authority known here. This compares names and key ids; a file check does not test the signatures." % root["subject"]))
    elif self_signed(leaf):
        found.append(("warn", SELF))
    elif self_signed(top):
        found.append(("warn", "Signed by %s, a private authority. Its certificate must be on every phone." % top["subject"]))
    else:
        found.append(missing_finding(top, "file", options.ca))
    return found + strength_findings(leaf, not options.web), leaf, None


# ---------- the command ----------

ORDER = ("fail", "warn", "unknown", "info", "ok")
WORDS = {"fail": "FAIL", "warn": "WARNING", "unknown": "NOT CHECKED", "info": "Note", "ok": "OK"}


def parse_target(text):
    """(host, port, is it SIP). A plain name means SIP over TLS on port 5061."""
    match = re.fullmatch(r"(?i)(?:(sips?|https|tls):(?://)?)?(\[[0-9a-f:.]+\]|[^\s:/@\[\]]+)(?::(\d{1,5}))?/?", text.strip())
    port = int(match[3]) if match and match[3] else None
    if not match or match[2].startswith("-") or (port is not None and not 0 < port < 65536):
        raise ValueError("%r is not a host. Use pbx.example.com, sips:pbx.example.com:5061 or https://pbx.example.com" % text)
    web = (match[1] or "").lower() == "https"
    return match[2].strip("[]"), port or (443 if web else 5061), not web


def report(results, now):
    lines = ["# Phone system certificates", "", "Checked %s." % time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now)), "",
             "| Checked | Result | Ends |", "|---|---|---|"]
    for r in results:
        lines.append("| %s | %s | %s |" % (r["target"].replace("|", "/"), WORDS[r["result"]], r["ends"] or "unknown"))
    for r in results:
        lines += ["", "## %s" % r["target"], ""]
        if r["subject"]:
            lines += ["Certificate for %s, issued by %s%s. SHA-256 `%s`" % (r["subject"], r["issuer"], ", read over " + r["tls"] if r["tls"] else "", r["sha256"]), ""]
        lines += ["- **%s:** %s" % (WORDS[f["level"]], f["text"]) for f in r["findings"]]
    return "\n".join(lines) + "\n"


def judge(label, check, now):
    try:
        found, leaf, version = check()
    except CannotCheck as exc:
        text = str(exc)
        found, leaf, version = [("unknown", text[:1].upper() + text[1:] + ".")], None, None
    found = sorted(found, key=lambda f: ORDER.index(f[0]))
    worst = found[0][0]
    return {"target": label, "result": "ok" if worst == "info" else worst, "tls": version,
            "subject": leaf and leaf["subject"], "issuer": leaf and leaf["issuer"], "sha256": leaf and leaf["sha256"],
            "ends": leaf and time.strftime("%Y-%m-%d", time.gmtime(leaf["ends"])), "findings": [{"level": a, "text": b} for a, b in found]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    host, file = commands.add_parser("host", help="check live services"), commands.add_parser("file", help="check certificate files, offline")
    host.add_argument("targets", nargs="+", metavar="HOST", help="pbx.example.com (SIP TLS, 5061), sips:host:port or https://host")
    host.add_argument("--connect", metavar="ADDRESS", help="connect here instead, but check the names of HOST")
    host.add_argument("--expect", metavar="FILE", help="the certificate file the service should be using")
    host.add_argument("--options", action="store_true", help="also send one SIP OPTIONS request, to see that SIP answers")
    host.add_argument("--quick", action="store_true", help="two or three connections per host instead of up to six")
    host.add_argument("--timeout", type=float, default=8, help="seconds per connection (default 8)")
    file.add_argument("files", nargs="+", metavar="FILE")
    file.add_argument("--web", action="store_true", help="judge names by web rules, not SIP rules")
    for command in (host, file):
        command.add_argument("--name", action="append", help="a name or address the phones are set to use (repeat for more)")
        command.add_argument("--ca", metavar="FILE", help="certificate of your own authority, used instead of the known ones")
        command.add_argument("--warn-days", type=float, default=30)
        command.add_argument("--fail-days", type=float, default=7)
        command.add_argument("--json", action="store_true")
        command.add_argument("-o", "--output", metavar="FILE", help="write the report here (never over an existing file)")
    options = parser.parse_args(argv)
    now = time.time()
    try:
        if not 0 <= options.fail_days <= options.warn_days:
            raise ValueError("--fail-days must not be more than --warn-days")
        if options.ca:
            read_file(options.ca)
        if options.command == "host":
            if not 0 < options.timeout <= 60:
                raise ValueError("--timeout must be between 0 and 60 seconds")
            targets = [parse_target(t) for t in options.targets]
            if len(targets) > 1 and (options.connect or options.expect or options.name):
                raise ValueError("--name, --connect and --expect need exactly one host")
            options.expect = options.expect and read_file(options.expect)[0][0]
            jobs = [("%s port %d (%s)" % (t[0], t[1], "SIP TLS" if t[2] else "HTTPS"), lambda t=t: check_host(t, options, now)) for t in targets]
        else:
            jobs = [(clean(Path(f).name.encode("utf-8", "replace")), lambda f=f: check_file(f, options, now)) for f in options.files]
        if options.output and Path(options.output).exists():
            raise ValueError("%s already exists; choose another name" % options.output)
    except (ValueError, CannotCheck, ssl.SSLError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    results = [judge(label, job, now) for label, job in jobs]
    text = json.dumps({"checked": int(now), "results": results}, indent=2) + "\n" if options.json else report(results, now)
    if options.output:
        with open(options.output, "x", encoding="utf-8") as handle:
            handle.write(text)
        print("Report written to %s" % options.output)
    else:
        sys.stdout.write(text)
    seen = {r["result"] for r in results}
    return 1 if seen & {"fail", "warn"} else 3 if "unknown" in {f["level"] for r in results for f in r["findings"]} else 0


if __name__ == "__main__":
    sys.exit(main())
