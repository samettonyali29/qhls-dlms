# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
"""Key-storage variants (spec §4.3) from qhls_m4 logs: per form, the boot cost of loading the meter's own bundle, the
meter's cycles per association for every profile (sum of its APDU steps in the replayed vector), the ML-KEM decaps
part, peak stack, and the expanded-form primitives.
usage: python3 -I dk_report.py LOG [LOG ...]   (capture.py output of qhls_m4_24.elf / qhls_m4_168.elf)"""
import re, sys

FORMS = {0: "seed (re-expand per use)", 1: "expanded, RAM cache", 2: "expanded, provisioned (flash)",
         3: "expanded + 7.3 check per use"}
for path in sys.argv[1:]:
    txt = open(path).read().splitlines()
    clock = next((l.split("clock=")[1].split()[0] for l in txt if "clock=" in l), "?")
    boot, assoc, prim = {}, {}, {}
    for l in txt:
        f = 0
        m = re.match(r"dk(\d) (.*)$", l)
        if m: f, l = int(m.group(1)), m.group(2)
        w = l.split()
        if not w: continue
        if w[0] == "bundle" and w[1] == "S":
            boot[f] = (int(w[4]), int(w[5]), int(w[2]))
        elif w[0] == "apdu" and w[1] == "0":
            m2 = re.match(r"qhls_v0_(0\d)_([ab])$", w[2])
            if not m2: continue
            dec = sum(int(x.split("=")[1].split(":")[0]) for x in w[8:] if x.startswith("kem_decaps="))
            a = assoc.setdefault((f, m2.group(1), m2.group(2)), [0, 0, 0])
            a[0] += int(w[6]); a[1] = max(a[1], int(w[7])); a[2] += dec
        elif w[0] == "prim" and any(k in w[1] for k in ("decaps", "expand", "dk_check", "keygen")):
            prim[w[1]] = (int(w[5]), int(w[6]))
    print(f"## {path} ({clock})\n")
    print("Loading the meter's own static bundle at boot (ML-KEM-768 key in these vectors; cycles, stack B):\n")
    print("| Form | cycles | stack |\n|---|---:|---:|")
    for f in sorted(boot): print(f"| {FORMS[f]} | {boot[f][0]:,} | {boot[f][1]:,} |")
    print("\nMeter cycles per association (all APDU steps of the replayed vector), ML-KEM decaps part, peak stack:\n")
    print("| Profile | Carr. | " + " | ".join(FORMS[f] for f in sorted({k[0] for k in assoc})) + " | saving (expanded vs seed) |")
    print("|---|---|" + "---:|" * (len({k[0] for k in assoc}) + 1))
    for p, c in sorted({(k[1], k[2]) for k in assoc}):
        cells = []
        for f in sorted({k[0] for k in assoc}):
            a = assoc.get((f, p, c))
            cells.append(f"{a[0] / 1e6:.2f} M (dec {a[2] / 1e6:.2f} M), {a[1]:,} B" if a else "-")
        s, e = assoc.get((0, p, c)), assoc.get((2, p, c))
        sav = f"{(s[0] - e[0]) / 1e6:.2f} M ({100 * (s[0] - e[0]) / s[0]:.1f} %)" if s and e else "-"
        print(f"| {p} | {c} | " + " | ".join(cells) + f" | {sav} |")
    print("\nPrimitives (mean cycles, stack B):\n")
    print("| Primitive | cycles | stack |\n|---|---:|---:|")
    for k, (cy, st) in prim.items(): print(f"| {k} | {cy:,} | {st:,} |")
    print()
