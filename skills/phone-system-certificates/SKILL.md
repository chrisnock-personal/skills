---
name: phone-system-certificates
description: Check the security certificates of phone systems over SIP TLS (sips, port 5061) and HTTPS, or offline from certificate files. Use when phones stopped registering, a secure trunk fails, a certificate is about to expire or was just renewed, or someone asks whether a PBX, SBC or phone provisioning server has a valid certificate - expiry, wrong name, missing intermediate, self-signed, wildcard on SIP, old certificate still in use, old TLS versions. Read-only.
compatibility: Python 3.9+ (standard library only). Works offline for certificate files. The live check needs network access to the hosts you name.
---

# Phone system certificates

Find out why phones or a provider refuse a secure connection, or show that nothing is about to break. Phones are stricter than browsers in some ways and looser in others, so a certificate that "works in the browser" can still stop every phone.

## Before anything

1. **Ask which hosts, and what the phones are set to use.** The name in the phone's settings is the name that must be in the certificate, not the server's own name. Check only hosts you were given. Do not scan for others.
2. **Never ask for a private key.** Certificates are public, keys are not. If someone offers a file with both, tell them to send only the certificate. The script skips key blocks, but the file should not travel.
3. **Is it live?** Each host gets up to six short connections. If the system bans addresses after failed handshakes, use `--quick` (two or three, and one more with `--options`) or have your address allowed first.

## Check a live service

```bash
python3 scripts/check_certs.py host pbx.example.com
python3 scripts/check_certs.py host sips:sbc.example.com:5061 https://provisioning.example.com -o report.md
```

A plain name means SIP over TLS on port 5061. If the certificate comes from the company's own authority, ask for that authority's certificate and use `--ca` from the start. Useful options:

| Option | Use it when |
|---|---|
| `--name NAME` | the phones use another name or an address, or a SIP domain such as `example.com`; repeat for more |
| `--connect ADDRESS` | the name does not lead there from this computer, or you test one server of several |
| `--ca FILE` | the company has its own authority, or the phones hold a self-signed certificate |
| `--expect FILE` | after a renewal, to see whether the service really uses the new file |
| `--options` | to prove SIP answers behind the certificate; sends one OPTIONS request, no call |

## Check a file, offline

```bash
python3 scripts/check_certs.py file new-cert.pem --name pbx.example.com
```

Reads PEM and DER, one or more certificates per file. It says whether the chain fits together, but it cannot test signatures without a live service, and it says so.

## Read the result

Exit code: 0 all fine, 1 something needs work, 2 wrong use, 3 something could not be checked. **Never report 3 as fine.** Say what was not checked and what is needed.

**When two runs differ, explain why before you report.** A run without `--ca` cannot know a private authority. If the run with the right `--ca` file is fine, the service is fine, and the other warning only means that phones need that authority's certificate.

**Match the finding to the complaint.** A fault that phones would accept, or an old certificate that is still valid, does not explain why they stopped today. Some phones do not check certificates at all, so one phone that registers does not prove that the certificate is good. If all is fine, say that the certificate is not the cause and ask about the phones' own settings, clock and list of authorities.

| Finding | What it means for phones | Usual fix |
|---|---|---|
| Expired, or ends soon | phones drop off at their next connection, often not all at once | renew, install, reload the service, then run `--expect` |
| Name not in the certificate | phones that check names refuse it | a certificate with the phones' name, or change the name in the phones |
| Only a wildcard covers the name | SIP does not allow wildcards (RFC 5922 section 7.2); some phones and providers refuse | a certificate with the exact name |
| Missing intermediate | browsers often repair this themselves, phones do not | put the intermediate after the certificate in the server's file |
| Self-signed or private authority | works only if each phone holds that certificate | load it through provisioning, then check with `--ca` |
| Service uses another certificate | the file was renewed but the service still holds the old one | reload or restart the service, in a quiet hour |
| Another certificate without SNI | many phones do not say which name they want and get the default | make the right certificate the default |
| Accepts old TLS | a risk, but old phones may need it | list the phone models before you switch it off |
| Servers only, no client use | matters only if your provider asks for your certificate (mutual TLS) | ask the provider which authority and use they need |

An authority "this computer knows" may be missing in an older phone. If one model fails and others work, compare that model's own list of authorities.

## Report

Lead with what will break and when, then the fix for each item, then what could not be checked. Propose changes; do not make them. A reload can drop calls, so installing a certificate or restarting a phone service needs the owner's yes.

## Limits

- It reads and compares certificates. It does not test whether calls are encrypted (SRTP), or whether a certificate was withdrawn by its authority.
- A server that asks callers for a certificate (mutual TLS) shows its own certificate, but the rest is marked as not checked. With TLS 1.3 only `--options` can show that it asks for one.
- On Python 3.9 a server that allows only TLS 1.3 cannot be read, and is reported as not checked. Newer versions can.
- `.p12` and `.pfx` files are not read, because they normally hold a private key.
