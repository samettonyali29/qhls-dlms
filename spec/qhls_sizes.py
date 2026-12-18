#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Q-HLS v0 size calculator (spec/QHLS_spec_v0.md, sections 4, 5, 10 and Appendix A).

It computes, for every profile, comparison design and carriage:
- the Q-HLS blob sizes;
- the DLMS APDU sizes, using the BER/A-XDR framing estimates of spec section 5;
- the HDLC I-frame and RR counts, and the half-duplex turnarounds;
- the time on the wire at a given baud rate (8N1, i.e. 10 bits per byte).

Run:  python3 -I spec/qhls_sizes.py [--info 128] [--baud 9600] [--md]
"""
import argparse
import math

# ---- primitive sizes (bytes) ----
MLKEM = {512: dict(ek=800, ct=768), 768: dict(ek=1184, ct=1088)}
MLDSA = {44: dict(sig=2420), 65: dict(sig=3309)}
PT = 64          # P-256 public key, raw x||y (DLMS convention)
NONCE = 16
KEYID = 8
MAC = 16
HDR = 2          # Q-HLS blob header: version || type
ENC = 1          # carriage (b) 0x11 blob: profile code C encapsulated for (spec v0.2)
ST = 8           # system title

# ---- profiles / designs ----
# static: static KEM parameter set or None; eph: ephemeral KEM parameter set or None;
# ecdh: whether Q_C/Q_S are sent; auth: 'kem' | 'sig44' | 'sig65' | 'psk'
DESIGNS = {
    "Q-HLS-Standard": dict(code=0x01, static=768, eph=768, ecdh=True, auth="kem"),
    "Q-HLS-Compact":  dict(code=0x02, static=768, eph=512, ecdh=True, auth="kem"),
    "Q-HLS-Light":    dict(code=0x03, static=512, eph=512, ecdh=True, auth="kem"),
    "Q-HLS-Static":   dict(code=0x04, static=768, eph=None, ecdh=True, auth="kem"),
    "PQ-KEM-768":     dict(code=0x41, static=768, eph=768, ecdh=False, auth="kem"),
    "PQ-KEM-512e":    dict(code=0x42, static=768, eph=512, ecdh=False, auth="kem"),
    "PQ-PSK-768":     dict(code=0x51, static=None, eph=768, ecdh=True, auth="psk"),
    "PQ-PSK-512":     dict(code=0x52, static=None, eph=512, ecdh=True, auth="psk"),
    "PQ-sig44-768":   dict(code=0x61, static=None, eph=768, ecdh=True, auth="sig44"),
    "PQ-sig44-512":   dict(code=0x62, static=None, eph=512, ecdh=True, auth="sig44"),
    "PQ-sig65-768":   dict(code=0x63, static=None, eph=768, ecdh=True, auth="sig65"),
}
N_OFFER = 4      # offered-list length used for the size figures


def blobs(d):
    """Return the Q-HLS blob sizes: msg1, msg2, msg3, msg4, msg5."""
    q = PT if d["ecdh"] else 0
    m1 = HDR + NONCE + KEYID + 1 + N_OFFER + q
    m2 = HDR + NONCE + 1 + q
    eph = MLKEM[d["eph"]] if d["eph"] else None
    m3 = HDR + (eph["ek"] if eph else 0)
    m4 = HDR + (eph["ct"] if eph else 0) + MAC
    if d["auth"] == "kem":
        st = MLKEM[d["static"]]
        m3 += st["ct"]                 # ct_S
        m4 += st["ct"]                 # ct_C
    elif d["auth"].startswith("sig"):
        sig = MLDSA[int(d["auth"][3:])]["sig"]
        m3 += sig                      # Sig_C
        m4 += sig                      # Sig_S
    m5 = HDR + MAC
    return [m1, m2, m3, m4, m5]


def ber_len(n):
    """Size of a BER length field."""
    return 1 if n < 128 else (2 if n < 256 else 3)


def axdr_len(n):
    """Size of an A-XDR length field."""
    return 1 if n < 128 else (2 if n < 256 else 3)


# Fixed AARQ/AARE fields (section 5.1): application context name 11; calling/responding
# AP-title 12; ACSE requirements 4; mechanism name 9; unciphered user-information 18.
AARQ_FIXED = 11 + 12 + 4 + 9 + 18
# AARE adds result 5 and result-source-diagnostic 7.
AARE_FIXED = 11 + 5 + 7 + 12 + 4 + 9 + 18


def auth_value(n):
    """Size of AC/AA [len] 80 [len] value (authentication-value, charstring choice)."""
    inner = 1 + ber_len(n) + n
    return 1 + ber_len(inner) + inner


def aarq(blob):
    body = AARQ_FIXED + auth_value(blob)
    return 1 + ber_len(body) + body


def aare(blob):
    body = AARE_FIXED + auth_value(blob)
    return 1 + ber_len(body) + body


def action_req(blob):
    # C3 01 C1 | class(2) | OBIS(6) | method(1) | present(1) | 09 len | data
    return 3 + 2 + 6 + 1 + 1 + 1 + axdr_len(blob) + blob


def action_rsp(blob):
    # C7 01 C1 | result(1) | present(1) | Data choice(1) | 09 len | data;
    # blob == 0 means no return parameters (C7 01 C1 00 00)
    if blob == 0:
        return 5
    return 3 + 1 + 1 + 1 + 1 + axdr_len(blob) + blob


def flow(d, carriage):
    """Return a list of (label, direction, blob, apdu) for each message."""
    m1, m2, m3, m4, m5 = blobs(d)
    if carriage == "a":
        return [
            ("AARQ (msg1)", "C>S", m1, aarq(m1)),
            ("AARE (msg2)", "S>C", m2, aare(m2)),
            ("ACTION msg3", "C>S", m3, action_req(m3)),
            ("ACTION-rsp msg4", "S>C", m4, action_rsp(m4)),
            ("ACTION msg5", "C>S", m5, action_req(m5)),
            ("ACTION-rsp msg6", "S>C", 0, action_rsp(0)),
        ]
    # carriage (b): the merged blob keeps one header (type 0x11 / 0x12); 0x11 adds enc (1 B, spec v0.2)
    b1 = m1 + m3 - HDR + ENC
    b2 = m2 + m4 - HDR
    return [
        ("AARQ (msg1+3)", "C>S", b1, aarq(b1)),
        ("AARE (msg2+4)", "S>C", b2, aare(b2)),
        ("ACTION msg5", "C>S", m5, action_req(m5)),
        ("ACTION-rsp msg6", "S>C", 0, action_rsp(0)),
    ]


# HDLC (section 5.4): flag 1 + format 2 + addresses (4 + 1) + control 1 + HCS 2 + info
# + FCS 2 + flag 1. The RR frame has no info and no HCS.
HDLC_OVH = 1 + 2 + 5 + 1 + 2 + 2 + 1
RR = 1 + 2 + 5 + 1 + 2 + 1
LLC = 3


def hdlc(apdu, info):
    n = math.ceil((apdu + LLC) / info)
    wire = apdu + LLC + n * HDLC_OVH + (n - 1) * RR
    return n, n - 1, wire


def report(info, baud, md):
    rows = []
    for name, d in DESIGNS.items():
        for car in ("a", "b"):
            fl = flow(d, car)
            blob = sum(f[2] for f in fl) + (ST * 2)   # system titles count as payload
            apdu = sum(f[3] for f in fl)
            frames = rrs = wire = 0
            for f in fl:
                n, r, w = hdlc(f[3], info)
                frames += n
                rrs += r
                wire += w
            turns = frames + rrs            # half-duplex transmissions (each I or RR frame)
            t = wire * 10 / baud
            rows.append((name, car, blob, apdu, frames, rrs, turns, wire, t))
    if md:
        print(f"| Design | Carr. | Payload B | APDU B | I-frames | RR | Transmissions "
              f"| Wire B | Wire s @{baud} |")
        print("|---|---|---|---|---|---|---|---|---|")
        for r in rows:
            print(f"| {r[0]} | ({r[1]}) | {r[2]:,} | {r[3]:,} | {r[4]} | {r[5]} | {r[6]} "
                  f"| {r[7]:,} | {r[8]:.2f} |")
    else:
        for r in rows:
            print(r)


def per_message(md):
    for name in ("Q-HLS-Standard", "Q-HLS-Compact", "Q-HLS-Light", "Q-HLS-Static"):
        d = DESIGNS[name]
        for car in ("a", "b"):
            print(f"\n{name} carriage ({car})")
            print("| Message | Dir | Blob B | APDU B |")
            print("|---|---|---|---|")
            for lab, di, b, a in flow(d, car):
                print(f"| {lab} | {di} | {b:,} | {a:,} |")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--info", type=int, default=128)
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--md", action="store_true")
    ap.add_argument("--per-message", action="store_true")
    a = ap.parse_args()
    if a.per_message:
        per_message(a.md)
    else:
        report(a.info, a.baud, a.md)
