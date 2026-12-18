# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Independent check of Q-HLS v0 test vectors (no Java code involved).

ML-KEM: OpenSSL CLI (genpkey hexseed, pkeyutl -encap hexikme, pkeyutl -decap).
P-256: plain Python arithmetic.  SHA-256 / HMAC / HKDF: Python standard library.
APDUs are re-parsed here and every transcript item is checked against the bytes on the wire.
Not covered: AES-GCM of the protected GET (no AES in the standard library; the C port checks it).

usage: python3 -I check_vectors.py OPENSSL_PREFIX VECTOR.json [...]
"""
import hashlib, hmac, json, os, subprocess, sys, tempfile

OSSL = sys.argv[1]
ENV = dict(os.environ, LD_LIBRARY_PATH=f"{OSSL}/lib64:{OSSL}/lib")
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
KEM = {"ML-KEM-512": (800, 768), "ML-KEM-768": (1184, 1088)}
PROFILES = {1: ("ML-KEM-768", "ML-KEM-768"), 2: ("ML-KEM-768", "ML-KEM-512"), 3: ("ML-KEM-512", "ML-KEM-512"), 4: ("ML-KEM-768", None)}
fails = 0

def ok(cond, what):
    global fails
    print(("  ok   " if cond else "  FAIL ") + what)
    fails += 0 if cond else 1

# ---------------------------------------------------------------- P-256
def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0]:
        if a[1] != b[1] or a[1] == 0: return None
        l = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) % P
    else:
        l = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)

def mul(k, pt):
    r = None
    for bit in bin(k)[2:]:
        r = add(r, r)
        if bit == "1": r = add(r, pt)
    return r

def pt(raw): return (int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
def raw(p): return p[0].to_bytes(32, "big") + p[1].to_bytes(32, "big")
def on_curve(p): return p[0] < P and p[1] < P and (p[1] ** 2 - (p[0] ** 3 - 3 * p[0] + B)) % P == 0
def ecdh(d, pub): return mul(int.from_bytes(d, "big"), pt(pub))[0].to_bytes(32, "big")

# ---------------------------------------------------------------- ML-KEM via OpenSSL
TMP = tempfile.mkdtemp(prefix="qhls_chk_")
def run(*a): subprocess.run([f"{OSSL}/bin/openssl", *a], check=True, env=ENV, capture_output=True)
def f(name): return os.path.join(TMP, name)
def kem_keygen(alg, seed):
    run("genpkey", "-algorithm", alg, "-pkeyopt", "hexseed:" + seed.hex(), "-out", f("k.pem"))
    run("pkey", "-in", f("k.pem"), "-pubout", "-outform", "DER", "-out", f("k.der"))
    spki = open(f("k.der"), "rb").read()
    return spki[-KEM[alg][0]:], spki[:-KEM[alg][0]], open(f("k.pem"), "rb").read()
PREFIX = {}
def kem_encaps(alg, ek, m):
    if alg not in PREFIX: PREFIX[alg] = kem_keygen(alg, bytes(64))[1]
    open(f("pub.der"), "wb").write(PREFIX[alg] + ek)
    run("pkeyutl", "-encap", "-pubin", "-inkey", f("pub.der"), "-keyform", "DER", "-pkeyopt", "hexikme:" + m.hex(), "-out", f("ct"), "-secret", f("ss"))
    return open(f("ct"), "rb").read(), open(f("ss"), "rb").read()
def kem_decaps(pem, ct):
    open(f("sk.pem"), "wb").write(pem); open(f("ct2"), "wb").write(ct)
    run("pkeyutl", "-decap", "-inkey", f("sk.pem"), "-in", f("ct2"), "-secret", f("ss2"))
    return open(f("ss2"), "rb").read()

# ---------------------------------------------------------------- BER / APDU parsing
def tlv(b, i):
    t, l = b[i], b[i + 1]; i += 2
    if l == 0x81: l = b[i]; i += 1
    elif l == 0x82: l = int.from_bytes(b[i:i + 2], "big"); i += 2
    return t, b[i:i + l], i + l
def elements(apdu):
    t, content, _ = tlv(apdu, 0)
    out, i = {}, 0
    while i < len(content):
        tg, v, i = tlv(content, i); out[tg] = v
    return t, out
def octet_after(apdu, head_len):          # ACTION: ... 09 len blob
    assert apdu[head_len] == 0x09
    _, v, _ = tlv(apdu, head_len); return v

def hkdf_expand(prk, info, n=32):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]

def check(path):
    v = json.load(open(path))
    H = lambda k: bytes.fromhex(v["handshake"][k])
    draws = {}
    for k, x in v["rng"]["draws"].items():   # a retried run draws twice ("m_S", "m_S#2"); the last draw belongs to the final handshake
        draws[k.split("#")[0]] = bytes.fromhex(x)
    cfg = v["config"]; code = int(v["profile"][2:4], 16); stat, eph = PROFILES[code]
    print(f"{os.path.basename(path)}: profile {code:#04x} carriage {v['carriage']}")
    # bundles: ek from seed (OpenSSL), P from scalar, h and kid
    bundles = {}
    for name, b in v["bundles"].items():
        ek, _, pem = kem_keygen(b["param"], bytes.fromhex(b["kem_seed_d_z"]))
        P_ = raw(mul(int.from_bytes(bytes.fromhex(b["ecdh_scalar"]), "big"), G))
        h = hashlib.sha256(ek + P_).digest()
        ok(ek.hex() == b["ek"] and P_.hex() == b["ecdh_pub"] and h.hex() == b["h"] and h[:8].hex() == b["kid"], f"bundle {name}: ek (OpenSSL), P, h, kid")
        bundles[name] = dict(ek=ek, pem=pem, d=bytes.fromhex(b["ecdh_scalar"]), P=P_, h=h)
    bS = bundles["S"]; bC = bundles["C_768" if stat == "ML-KEM-768" else "C_512"]
    # wire: the last successful handshake is the last AARQ onwards
    ap = [(a["dir"], a["name"], bytes.fromhex(a["hex"])) for a in v["apdus"]]
    k0 = max(i for i, a in enumerate(ap) if a[1] == "AARQ")
    hs = ap[k0:]
    _, q = elements(hs[0][2]); _, r = elements(hs[1][2])
    auth_q = tlv(q[0xAC], 0)[1]; auth_r = tlv(r[0xAA], 0)[1]
    init_req = tlv(q[0xBE], 0)[1]; init_rsp = tlv(r[0xBE], 0)[1]
    st_c = tlv(q[0xA6], 0)[1]; st_s = tlv(r[0xA4], 0)[1]
    ctS_len, ek_len_e = KEM[stat][1], (KEM[eph][0] if eph else 0)
    if v["carriage"] == "a":
        body1 = auth_q[2:]; body2 = auth_r[2:]
        msg3 = octet_after(hs[2][2], 13); msg4 = octet_after(hs[3][2], 6); msg5 = octet_after(hs[4][2], 13)
        b3, b4 = msg3[2:], msg4[2:]
    else:
        n = auth_q[3 + 24]; l1 = 16 + 8 + 1 + n + 64
        ok(auth_q[2] == code, "0x11 enc byte equals the selected profile")
        body1 = auth_q[3:3 + l1]; b3 = auth_q[3 + l1:]
        body2 = auth_r[2:2 + 81]; b4 = auth_r[2 + 81:]
        msg5 = octet_after(hs[2][2], 13)
    ctS, epk = b3[:ctS_len], b3[ctS_len:]
    ctC = b4[:KEM[stat][1]]; ctE = b4[KEM[stat][1]:-16]; macS = b4[-16:]
    nC, kid, nn = body1[:16], body1[16:24], body1[24]; lC = body1[25:25 + nn]; qC = body1[25 + nn:]
    nS, sel, qS = body2[:16], body2[16], body2[17:]
    ok(sel == code and kid == bS["h"][:8] and on_curve(pt(qC)) and on_curve(pt(qS)), "sel, kid_S, Q_C and Q_S on the curve")
    # transcript items rebuilt from the wire and local values
    items = [(0x00, bytes([0, 0x0A if v["carriage"] == "a" else 0x0B])), (0x01, tlv(q[0xA1], 0)[1]), (0x02, q[0x8B]),
             (0x03, cfg["SAP_C"].to_bytes(2, "big")), (0x04, cfg["LDA_S"].to_bytes(2, "big")), (0x05, st_c), (0x06, init_req),
             (0x07, body1), (0x08, st_s), (0x09, init_rsp), (0x0A, body2), (0x0B, bS["h"]), (0x0C, bC["h"]), (0x0D, ctS)]
    if eph: items.append((0x0E, epk))
    items.append((0x0F, ctC))
    if eph: items.append((0x10, ctE))
    ok([(t, x.hex()) for t, x in items] == [(int(i["tag"][1:], 16), i["value"]) for i in v["transcript"][:-1]], f"{len(items)} transcript items match the wire and the bundles")
    enc = lambda t, x: bytes([t]) + len(x).to_bytes(2, "big") + x
    pre = b"DLMS-QHLS-v0 transcript" + b"".join(enc(t, x) for t, x in items)
    th2 = hashlib.sha256(pre).digest(); th3 = hashlib.sha256(pre + enc(0x11, macS)).digest()
    ok(th2 == H("TH2") and th3 == H("TH3"), "TH2 and TH3")
    # KEM values via OpenSSL, using the recorded randomness
    ct, kS = kem_encaps(stat, bS["ek"], draws["m_S"]); ok(ct == ctS and kS == H("K_S"), "ct_S, K_S: OpenSSL encaps with m_S")
    ok(kem_decaps(bS["pem"], ctS) == kS, "K_S: OpenSSL decaps with dk_S")
    ct, kC = kem_encaps(stat, bC["ek"], draws["m_C"]); ok(ct == ctC and kC == H("K_C"), "ct_C, K_C: OpenSSL encaps with m_C")
    ikm_k = kS + kC
    if eph:
        ek_e, _, pem_e = kem_keygen(eph, draws["seed_e"]); ok(ek_e == epk, "epk_e from seed_e (OpenSSL)")
        ct, kE = kem_encaps(eph, epk, draws["m_e"]); ok(ct == ctE and kE == H("K_e"), "ct_e, K_e: OpenSSL encaps with m_e")
        ok(kem_decaps(pem_e, ctE) == kE, "K_e: OpenSSL decaps with esk_e"); ikm_k += kE
    # ECDH from the recorded scalars
    qc, qs = draws["q_C"], draws["q_S"]
    ok(raw(mul(int.from_bytes(qc, "big"), G)) == qC and raw(mul(int.from_bytes(qs, "big"), G)) == qS, "Q_C, Q_S from the recorded scalars")
    z = ecdh(qc, qS), ecdh(qc, bS["P"]), ecdh(bC["d"], qS)
    z_s = ecdh(qs, qC), ecdh(bS["d"], qC), ecdh(qs, bC["P"])
    ok(z == z_s and z[0] == H("Z_ecdh") and z[1] == H("Z_es") and z[2] == H("Z_se"), "Z_ecdh, Z_es, Z_se (both directions)")
    ikm = b"".join(z) + ikm_k; ok(ikm == H("IKM"), f"IKM ({len(ikm)} B)")
    prk = hmac.new(th2, ikm, hashlib.sha256).digest(); ok(prk == H("PRK"), "PRK = HKDF-Extract(TH2, IKM)")
    for lab, key in [("s finished", "K_fin_S"), ("c finished", "K_fin_C"), ("ded key", "K_ded"), ("auth key", "AK_sess"), ("exporter", "K_exp")]:
        ok(hkdf_expand(prk, b"DLMS-QHLS-v0 " + lab.encode()) == H(key), f"{key}")
    ok(hmac.new(H("K_fin_S"), th2, hashlib.sha256).digest()[:16] == macS == H("MAC_S"), "MAC_S on the wire")
    ok(msg5 == bytes([0, 5]) + hmac.new(H("K_fin_C"), th3, hashlib.sha256).digest()[:16], "MAC_C on the wire")
    g = v["first_protected_get"]; rq = bytes.fromhex(g["request_apdu"])
    ok(rq[0] == 0xD0 and rq[2] == 0x3F and rq[3:7] == b"\0\0\0\1", "ded-get-request: SC 0x3F, IC 1 (AES-GCM not checked here)")

for p in sys.argv[2:]: check(p)
print("ALL INDEPENDENT CHECKS PASSED" if fails == 0 else f"{fails} CHECK(S) FAILED")
sys.exit(1 if fails else 0)
