# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Flash and static RAM of the gurux_meter firmware by component, from the linker map.
usage: python3 -I footprint.py build/<cfg>/gurux_meter.map"""
import collections, re, sys

GROUPS = [
    ("Gurux DLMS library (with the Q-HLS + ARQ patches)", lambda f: "/gx/" in f or "/gx_nomalloc/" in f),
    ("Q-HLS module: qhls.c, sha256.c, key file, glue", lambda f: f.split("/")[-1] in ("qhls.o", "sha256.o", "qhls_keyfile.o", "qhls_glue.o")),
    ("ML-KEM-768 (pqm4 m4fstack)", lambda f: f.endswith("kem768.o")),
    ("ML-KEM-512 (pqm4 m4fstack)", lambda f: f.endswith("kem512.o")),
    ("Keccak / FIPS 202 (pqm4)", lambda f: f.split("/")[-1] in ("fips202.o", "keccakf1600.o")),
    ("AES-256 + GHASH + backend glue", lambda f: f.split("/")[-1].startswith(("aes", "ghash", "qhls_crypto_m4"))),
    ("P-256 (P256-Cortex-M4)", lambda f: f.split("/")[-1].startswith("p256")),
    ("DRBG: CTR_DRBG AES-256, entropy hookup, boot KAT (qhls_drbg.c, rng.c)", lambda f: f.split("/")[-1] in ("qhls_drbg.o", "rng.o")),
    ("key material: TEST key file (text), provisioned expanded keys (DK=flash)", lambda f: f.endswith(("keys.o", "dkblob.o"))),
    ("board + meter application (RTT buffers, UART, objects)", lambda f: f.split("/")[-1] in ("board.o", "meter.o")),
    ("libopencm3", lambda f: "libopencm3" in f),
    ("newlib / libgcc / libm (printf, malloc, ...)", lambda f: True),
]
comp = collections.OrderedDict((g, [0, 0]) for g, _ in GROUPS)
txt = open(sys.argv[1]).read().split("Linker script and memory map", 1)[1]
out = None
for ln in txt.splitlines():
    m = re.match(r"^(\.\S+)\s", ln)
    if m and not ln.startswith(" "): out = m.group(1); continue
    m = re.match(r"^ (?:\.\S+|COMMON)?\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+\.(?:o|a\(.*\)))\s*$", ln)
    if not m or out not in (".text", ".data", ".bss", ".rtt"): continue
    size, f = int(m.group(2), 16), m.group(3)
    g = next(g for g, test in GROUPS if test(f))
    if out in (".text", ".data"): comp[g][0] += size
    if out in (".data", ".bss", ".rtt"): comp[g][1] += size
print("| Component | Flash B | Static RAM B |\n|---|---:|---:|")
for g, (fl, ram) in comp.items(): print(f"| {g} | {fl:,} | {ram:,} |")
q = [g for g, _ in GROUPS[1:8]]
print(f"| **Q-HLS additions (module + crypto)** | **{sum(comp[g][0] for g in q):,}** | **{sum(comp[g][1] for g in q):,}** |")
print(f"| **total** | **{sum(v[0] for v in comp.values()):,}** | **{sum(v[1] for v in comp.values()):,}** |")
