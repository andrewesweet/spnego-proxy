#!/usr/bin/env python3
"""Decode a base64 Negotiate token and print its size and SPNEGO mechanisms."""
import base64
import sys

OIDS = {
    "1.3.6.1.5.5.2": "SPNEGO",
    "1.2.840.113554.1.2.2": "krb5",
    "1.2.840.48018.1.2.2": "MS-krb5",
    "1.3.6.1.4.1.311.2.2.10": "NTLM",
    "1.3.6.1.5.2.5": "IAKERB",
    "1.2.840.113554.1.2.2.3": "krb5 GSS-API",
}


def der_len(b, i):
    n = b[i]
    i += 1
    if n < 0x80:
        return n, i
    k = n & 0x7F
    val = 0
    for _ in range(k):
        val = (val << 8) | b[i]
        i += 1
    return val, i


def oid_str(b):
    if not b:
        return ""
    first = b[0]
    parts = [first // 40, first % 40]
    val = 0
    for x in b[1:]:
        val = (val << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def walk(b, start, end, depth, mode, out):
    i = start
    while i < end:
        tag = b[i]
        i += 1
        ln, i = der_len(b, i)
        body = b[i:i + ln]
        if tag == 0x06:
            o = oid_str(body)
            out["oids"].append(o)
            if mode == "mechtypes":
                out["mechs"].append(o)
            print("  " * depth + f"OID {o} ({OIDS.get(o, 'unknown')})")
        elif tag == 0x30:
            print("  " * depth + f"SEQUENCE len={ln}")
            walk(body, 0, len(body), depth + 1, mode, out)
        elif tag == 0xA0 and depth == 0:
            print("  " * depth + f"[0] len={ln}")
            walk(body, 0, len(body), depth + 1, mode, out)
        elif tag == 0xA0:  # context-specific in SEQUENCE
            print("  " * depth + f"[0] len={ln}")
            walk(body, 0, len(body), depth + 1, "mechtypes", out)
        elif tag in (0xA1, 0xA2, 0xA3):
            name = {0xA1: "[1] reqFlags/negState", 0xA2: "[2] mechToken/supportedMech", 0xA3: "[3] mechListMIC/mechListMIC"}[tag]
            print("  " * depth + f"{name} len={ln}")
            walk(body, 0, len(body), depth + 1, "", out)
        elif tag == 0x04:
            print("  " * depth + f"OCTET STRING len={ln}")
        elif tag == 0x03:
            print("  " * depth + f"BIT STRING len={ln}")
        else:
            print("  " * depth + f"tag=0x{tag:02x} len={ln}")
            # Recurse into constructed tags.
            if tag & 0x20:
                walk(body, 0, len(body), depth + 1, mode, out)
        i += ln


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: inspect-token.py <base64-token>")
    tok = sys.argv[1]
    if tok.startswith("Negotiate "):
        tok = tok[10:]
    raw = base64.b64decode(tok)
    print(f"base64_len={len(tok)} decoded_len={len(raw)} first_byte=0x{raw[0]:02x}")
    out = {"oids": [], "mechs": []}
    walk(raw, 0, len(raw), 0, "", out)
    print("mechs=" + ",".join(out["mechs"]))


if __name__ == "__main__":
    main()
