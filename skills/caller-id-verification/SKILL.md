---
name: caller-id-verification
description: Check the caller ID signature of phone calls (STIR/SHAKEN) offline, from a packet capture, a SIP log or a pasted Identity header. Use when calls show up as spam, scam likely or unverified, when a provider asks about attestation level A, B or C, when calls are refused with 428, 436, 437 or 438, or when someone wants to decode an Identity header or PASSporT. Checks the signature, certificate, age, numbers and forwarding, and says in plain words whether signing can explain the label. Read-only, no network.
compatibility: Python 3.9+ (standard library only). Works offline. The certificate and the list of approved authorities are given as files.
---

# Caller ID signature check

Find out whether the signature on a call is good, and whether it can explain a "spam" label. A signature shows who vouches for the number. It does not show that the call is wanted, so a perfect signature can still end up labelled.

## Before anything

1. **Where was the call recorded?** This decides what you can say.
   - Where the call **arrives**: the best place. What you see is what the called side checks.
   - Between a phone system and **its own provider**, outgoing: usually no signature, because the provider adds it later. That is not a fault. Ask the provider for the Identity header it sent, or record a test call where it arrives.
2. **Which country?** Signing is required in some countries, such as the US, and not used in others. If the country does not use it, a missing signature explains nothing.
3. **Phone numbers are personal data.** Use `--mask` for a report that leaves the company.

## Run the check

```bash
python3 scripts/check_caller_id.py call.pcap --mask
```

It reads pcap, pcapng, a text log of SIP messages, or a file with only the Identity header (`-` reads pasted text). The first run usually ends with "not checked", and shows the certificate address. Then:

```bash
python3 scripts/check_caller_id.py call.pcap --cert sp.pem --ca authorities.pem
```

| Option | Use it when |
|---|---|
| `--cert FILE` | you have the certificate from the address in the token; `ADDRESS=FILE` when a call has several signatures |
| `--ca FILE` | you have the certificates of the authorities approved in that country (ask the provider) |
| `--time` | the input is text; give the time the call was made, such as `2026-01-31T14:05:00Z` |
| `--country 44` | numbers in the call are written without a country code |
| `--max-age` | the far end uses another limit than 60 seconds |

**The certificate address comes from the call, so an attacker can choose it.** The script never opens it. Do not download it on your own: show the address to the user, and fetch it only after their yes, with https, from a computer where that is safe. Never fetch an address that points inside the network.

## Read the result

Exit code: 0 all fine, 1 something needs work, 2 wrong use, 3 something could not be checked. **Never report 3 as fine.** Say what was not checked and which file or time is needed.

| Finding | What it means | Who fixes it |
|---|---|---|
| Level A | the signer knows the caller and the right to use the number | nobody, look at reputation |
| Level B | the signer knows its customer, not the right to the number; common for numbers bought elsewhere | show the provider proof that the number is yours |
| Level C | the signer only passed the call on | the provider that first takes the call has to sign it |
| Number not the signed one | something changed the number after signing, often a forwarding rule or a number format | the system that changed it: sign after the change, or add a forwarding signature (div) |
| Token too old or in the future | a wrong clock, a slow route, or a token used again | the signer's clock (NTP), then the route |
| Signature does not fit | the token was changed, or this is the wrong certificate | check that the file is from the address in the token, then the signer |
| Certificate expired, no TNAuthList, unknown authority | the far end does not accept the signer | the signer |
| Refused with 436 | the far end could not fetch the certificate | the signer: address, firewall, https |
| No signature where the call arrives | never signed, or lost on an older link | the caller's provider |
| `verstat` says failed or none | the provider that delivered the call did the check, and this is its result | send the call details to that provider |

**One call is one sample.** Calls take different routes. If the complaint is about some calls only, compare a good and a bad one.

## When the signature is fine

Say so plainly: signing is not the cause. Labels come from the analytics companies that the mobile networks use, which weigh complaints, many short calls, high volume from a new number, and old listings of a reused number. Useful next steps: register the numbers with those companies, check whether the number belonged to someone else before, and look at answer rate and call length per number. Do not promise that a label goes away.

## Report

Lead with one sentence: is the signature good, and can it explain the complaint? Then the faults with who has to fix each, then what was not checked. Do not advise anyone to use a number they do not have the right to use, or to work around a label by changing numbers.

## Limits

- It does not check whether a certificate was withdrawn, and cannot know whether the provider really owns the number.
- It checks ES256 signatures, the only kind these standards allow. An authority with another kind of signature is reported as not checked.
- Encrypted SIP (TLS) cannot be read from a capture. Use the SIP log of the phone system.
- The short form of the token and nested forwarding tokens (div-o) are recognised but not fully checked.
- It is a technical check, not legal advice about the rules in a country.
